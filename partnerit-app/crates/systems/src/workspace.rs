//! Workspaces: the parts a person divides the registry into, so that an agent started in one sees only that part.
//!
//! A workspace has a name and a parent, so workspaces form a tree. A system names its workspace
//! ([`crate::System::workspace`]); a host names one too, which counts only while the host is in no system
//! ([`crate::Host::workspace`]): a host in systems is in the workspaces of its systems, perhaps in several. Clusters and
//! cloud accounts are host records and follow the same rules. Only a person changes workspaces; what an agent adds lands
//! in its own ([`crate::View`]).
//!
//! # Several cores
//!
//! The tree is shared by the organisation. Each field (the name, the parent, the workspace of a system or of a host) keeps
//! the value with the latest time, whatever the order in which the changes arrive. A local change is written with a time
//! after the one stored for the field, so that a person who sees a value and changes it wins over it, also when the clock
//! of the other computer is ahead.
//!
//! Nothing of this can be refused when it is merged, so what two cores did at the same time is settled when the tree is
//! read, by one function ([`resolve`]). The server has the same function in TypeScript
//! (`partnerit-server/server/lib/workspaces.ts`), and both are tested with `tests/fixtures/workspaces.json`.
//!
//! A deletion is one change, not a move of every member: the members keep the identifier they had and are read one level
//! up, through the tombstone. A member another core adds at the same moment is therefore not lost, and an agent that runs
//! in the workspace while it is deleted keeps what it had.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::error::{invalid, Error, Result};
use crate::model::{looks_like_secret, validate_text, ChangeKind, Host};
use crate::store::State;
use crate::{check_uuid, host_index, new_uuid, parse_time, push_change, rfc3339, system_index, Registry};

/// How deep workspaces may be nested. Checked when a person creates or moves one, never on merged data.
pub const MAX_WORKSPACE_DEPTH: usize = 8;
/// How many workspaces a person may create. Checked as [`MAX_WORKSPACE_DEPTH`].
pub const MAX_WORKSPACES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    /// UUID, permanent, the same on every core of the organisation.
    pub id: String,
    pub name: String,
    /// As it was set; the parent to show is [`Tree::parent`].
    pub parent: Option<String>,
    pub created_at: String,
    /// Empty when the server did not say it.
    pub created_by: String,
    /// When the name was last set.
    pub name_at: String,
    /// When the parent was last set.
    pub parent_at: String,
}

/// The tombstone of a deleted workspace. It is final and kept for good: what still names the workspace is read through it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedWorkspace {
    pub id: String,
    /// Where its content went; `None` is "No workspace".
    pub moved_to: Option<String>,
    pub deleted_at: String,
    /// `None` for a deletion that came from the server, whose answer does not name the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_by: Option<String>,
}

// ---- the tree

/// The workspaces as they are read: [`resolve`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tree {
    /// The live workspaces with their names.
    live: BTreeMap<String, String>,
    deleted: BTreeSet<String>,
    /// The accepted edges: a live workspace to its parent, a deleted one to where its content went.
    up: HashMap<String, String>,
    /// Live workspaces whose edge would close a cycle. They are at the top level.
    ignored: Vec<String>,
}

/// Reads the tree. The edges are added in the order of their times (equal times: of the identifiers), and one that would
/// close a cycle is left out: of two moves that together make a cycle the later one does not count, on every core and on
/// the server alike. A tombstone wins over a workspace with the same identifier.
pub fn resolve(workspaces: &[Workspace], deleted: &[DeletedWorkspace]) -> Tree {
    let mut tree = Tree { deleted: deleted.iter().map(|d| d.id.clone()).collect(), ..Tree::default() };
    let mut edges: Vec<(&str, &str, &str)> = deleted.iter().filter_map(|d| Some((d.deleted_at.as_str(), d.id.as_str(), d.moved_to.as_deref()?))).collect();
    for w in workspaces.iter().filter(|w| !tree.deleted.contains(&w.id)) {
        tree.live.insert(w.id.clone(), w.name.clone());
        edges.extend(w.parent.as_deref().map(|p| (w.parent_at.as_str(), w.id.as_str(), p)));
    }
    edges.sort_unstable();
    for (_, id, to) in edges {
        if !tree.walk(to).any(|x| x == id) {
            tree.up.insert(id.to_string(), to.to_string());
        } else if tree.live.contains_key(id) {
            tree.ignored.push(id.to_string());
        }
    }
    tree
}

impl Tree {
    /// `id` and everything above it, tombstones and unknown identifiers included.
    fn walk<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a str> {
        std::iter::successors(Some(id), |x| self.up.get(*x).map(String::as_str))
    }

    /// The workspace that a stored identifier means now: itself, or the first live one above a deleted one. `None` is "No
    /// workspace", also for an identifier whose creation has not arrived yet.
    pub fn effective(&self, id: &str) -> Option<&str> {
        self.walk(id).find_map(|x| self.live.get_key_value(x)).map(|(id, _)| id.as_str())
    }

    /// Whether what is stored with `id` is in `scope` or in a workspace below it. A deleted `scope` keeps its content. One
    /// that is not known contains nothing: it never means "everything".
    pub fn within(&self, id: &str, scope: &str) -> bool {
        self.knows(scope) && self.walk(id).any(|x| x == scope)
    }

    /// Whether there is, or was, such a workspace.
    pub fn knows(&self, id: &str) -> bool {
        self.is_live(id) || self.deleted.contains(id)
    }

    pub fn is_live(&self, id: &str) -> bool {
        self.live.contains_key(id)
    }

    pub fn name(&self, id: &str) -> Option<&str> {
        self.live.get(id).map(String::as_str)
    }

    /// The live workspace directly above `id`; `None` at the top level.
    pub fn parent(&self, id: &str) -> Option<&str> {
        self.effective(self.up.get(id)?)
    }

    /// The live workspaces directly under `parent` (`None`: the top level), by identifier.
    pub fn children(&self, parent: Option<&str>) -> Vec<&str> {
        self.live.keys().map(String::as_str).filter(|id| self.parent(id) == parent).collect()
    }

    /// The names from the top level down to `id`; empty for a workspace that is not live.
    pub fn path(&self, id: &str) -> Vec<&str> {
        let mut names: Vec<&str> = std::iter::successors(self.is_live(id).then_some(id), |x| self.parent(x)).filter_map(|x| self.name(x)).collect();
        names.reverse();
        names
    }

    /// How many levels there are from `id` down, itself included.
    fn height(&self, id: &str) -> usize {
        1 + self.children(Some(id)).into_iter().map(|c| self.height(c)).max().unwrap_or(0)
    }
}

impl State {
    pub(crate) fn tree(&self) -> Tree {
        resolve(&self.workspaces, &self.deleted_workspaces)
    }
}

// ---- results

/// What is directly in a workspace, by identifier, each list sorted. Hosts in systems are not listed: they follow them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceContent {
    pub systems: Vec<String>,
    pub hosts: Vec<String>,
    pub children: Vec<String>,
}

/// What [`Registry::delete_workspace`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDeletion {
    /// The workspace as it was.
    pub workspace: Workspace,
    /// Where its content is read now; `None` is "No workspace".
    pub moved_to: Option<String>,
    pub content: WorkspaceContent,
}

/// The workspace of a system as the server's registry has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemWorkspace {
    pub system: String,
    /// `None`: taken out of every workspace.
    pub workspace: Option<String>,
    pub at: String,
}

/// The workspaces of the organisation as the server has them ([`Registry::sync_workspaces`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceDownload {
    pub workspaces: Vec<Workspace>,
    pub deleted: Vec<DeletedWorkspace>,
    pub systems: Vec<SystemWorkspace>,
}

// ---- helpers on the state

/// The rule for a workspace name: as for a system name.
pub fn validate_workspace_name(s: &str) -> Result<String> {
    let name = validate_text("workspace name", s)?;
    if looks_like_secret(&name) {
        return Err(invalid("workspace name", "", "must not contain what looks like a secret"));
    }
    Ok(name)
}

/// The time of a change of a field that was last set at `stored`: now, or just after `stored` when that is not earlier.
fn after(now: &str, stored: Option<&str>) -> String {
    match stored {
        Some(s) if s >= now => parse_time(s).and_then(|t| t.checked_add(time::Duration::MILLISECOND)).map_or_else(|| now.to_string(), rfc3339),
        _ => now.to_string(),
    }
}

fn live_index(st: &State, id: &str) -> Result<usize> {
    st.workspaces.iter().position(|w| w.id == id).ok_or_else(|| Error::UnknownWorkspace(id.to_string()))
}

/// `name` is free among the workspaces directly under `parent`, apart from `except`.
fn name_is_free(tree: &Tree, parent: Option<&str>, name: &str, except: Option<&str>) -> Result<()> {
    let wanted = name.to_lowercase();
    let taken = tree.children(parent).into_iter().any(|c| Some(c) != except && tree.name(c).is_some_and(|n| n.to_lowercase() == wanted));
    if taken {
        Err(Error::WorkspaceNameTaken(name.to_string()))
    } else {
        Ok(())
    }
}

fn set_parent(st: &mut State, i: usize, parent: Option<String>, now: &str) {
    let at = after(now, Some(&st.workspaces[i].parent_at));
    let w = &mut st.workspaces[i];
    (w.parent, w.parent_at) = (parent.clone(), at.clone());
    let workspace = w.id.clone();
    push_change(st, &at, ChangeKind::WorkspaceMoved { workspace, parent });
}

/// Writes down what the person sees for the workspaces whose edge is left out of the tree: they are at the top level. Not
/// in the design, and needed because the choice of the edge to leave out depends on all the others: without it a move of
/// one workspace could bring the ignored edge of another back, and the person's own move could be the one that is ignored.
fn settle(st: &mut State, tree: &Tree, now: &str) {
    for id in &tree.ignored {
        if let Ok(i) = live_index(st, id) {
            set_parent(st, i, None, now);
        }
    }
}

/// Puts a system into a workspace. The identifier is stored as it is given.
pub(crate) fn put_system(st: &mut State, i: usize, workspace: Option<String>, now: &str) {
    if st.systems[i].workspace == workspace {
        return;
    }
    let at = after(now, st.systems[i].workspace_at.as_deref());
    let s = &mut st.systems[i];
    (s.workspace, s.workspace_at) = (workspace.clone(), Some(at.clone()));
    let system = s.id.clone();
    push_change(st, &at, ChangeKind::SystemWorkspaceSet { system, workspace });
}

/// As [`put_system`], for the own workspace of a host.
pub(crate) fn put_host(st: &mut State, i: usize, workspace: Option<String>, now: &str) {
    if st.hosts[i].workspace == workspace {
        return;
    }
    let at = after(now, st.hosts[i].workspace_at.as_deref());
    let h = &mut st.hosts[i];
    (h.workspace, h.workspace_at) = (workspace.clone(), Some(at.clone()));
    let host = h.id.clone();
    push_change(st, &at, ChangeKind::HostWorkspaceSet { host, workspace });
}

/// A host left a system that is in `workspace`. When it was the last one, the host stays in that workspace: otherwise it
/// would fall into "No workspace" without anybody saying so.
pub(crate) fn host_left(st: &mut State, i: usize, workspace: Option<String>, now: &str) {
    if st.hosts[i].systems.is_empty() {
        put_host(st, i, workspace, now);
    }
}

/// The workspaces a host is in: those of its systems, or its own while it is in none. Stored identifiers.
pub(crate) fn stored_of_host<'a>(st: &'a State, h: &'a Host) -> Vec<Option<&'a str>> {
    if h.systems.is_empty() {
        return vec![h.workspace.as_deref()];
    }
    h.systems.iter().filter_map(|id| st.systems.iter().find(|s| s.id == *id)).map(|s| s.workspace.as_deref()).collect()
}

fn content_of(st: &State, tree: &Tree, id: &str) -> WorkspaceContent {
    let here = |stored: Option<&str>| stored.and_then(|w| tree.effective(w)) == Some(id);
    let sorted = |mut list: Vec<String>| {
        list.sort_unstable();
        list
    };
    WorkspaceContent {
        systems: sorted(st.systems.iter().filter(|s| here(s.workspace.as_deref())).map(|s| s.id.clone()).collect()),
        hosts: sorted(st.hosts.iter().filter(|h| h.systems.is_empty() && here(h.workspace.as_deref())).map(|h| h.id.clone()).collect()),
        children: sorted(tree.children(Some(id)).into_iter().map(str::to_string).collect()),
    }
}

/// The workspace a person names as a target: a live one.
pub(crate) fn target(tree: &Tree, id: Option<&str>) -> Result<()> {
    match id {
        Some(w) if !tree.is_live(w) => Err(Error::UnknownWorkspace(w.to_string())),
        _ => Ok(()),
    }
}

// ---- the person's side

impl Registry {
    /// The live workspaces, in the order they were added. The place of each is in [`Registry::workspace_tree`].
    pub fn workspaces(&self) -> Vec<Workspace> {
        self.read(|st| st.workspaces.clone())
    }

    pub fn workspace(&self, id: &str) -> Option<Workspace> {
        self.read(|st| st.workspaces.iter().find(|w| w.id == id).cloned())
    }

    pub fn workspace_tree(&self) -> Tree {
        self.read(State::tree)
    }

    /// What is directly in a live workspace.
    pub fn workspace_content(&self, id: &str) -> Result<WorkspaceContent> {
        self.read(|st| {
            live_index(st, id)?;
            Ok(content_of(st, &st.tree(), id))
        })
    }

    /// The workspaces of every host, by its identifier, as they are read: the ones of its systems (each once), or its own.
    /// An empty list is "No workspace". A host with one system in a workspace and one in none lists only the first.
    pub fn host_workspaces(&self) -> HashMap<String, Vec<String>> {
        self.read(|st| {
            let tree = st.tree();
            let of = |h: &Host| {
                let mut seen = HashSet::new();
                stored_of_host(st, h).into_iter().flatten().filter_map(|w| tree.effective(w)).filter(|w| seen.insert(*w)).map(str::to_string).collect()
            };
            st.hosts.iter().map(|h| (h.id.clone(), of(h))).collect()
        })
    }

    /// A person creates a workspace under `parent` (`None`: at the top level). `by` is the user identifier.
    pub fn create_workspace(&self, name: &str, parent: Option<&str>, by: &str) -> Result<Workspace> {
        let name = validate_workspace_name(name)?;
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            let tree = st.tree();
            target(&tree, parent)?;
            name_is_free(&tree, parent, &name, None)?;
            if st.workspaces.len() >= MAX_WORKSPACES {
                return Err(Error::WorkspaceLimit { what: "workspaces", most: MAX_WORKSPACES });
            }
            if parent.map_or(0, |p| tree.path(p).len()) >= MAX_WORKSPACE_DEPTH {
                return Err(Error::WorkspaceLimit { what: "levels of workspaces", most: MAX_WORKSPACE_DEPTH });
            }
            let parent = parent.map(str::to_string);
            let w = Workspace { id: new_uuid(), name, parent, created_at: now.into(), created_by: by, name_at: now.into(), parent_at: now.into() };
            push_change(st, now, ChangeKind::WorkspaceCreated { workspace: w.id.clone(), name: w.name.clone(), parent: w.parent.clone(), created_by: w.created_by.clone() });
            st.workspaces.push(w.clone());
            Ok(w)
        })
    }

    /// Returns the workspace before and after.
    pub fn rename_workspace(&self, id: &str, name: &str) -> Result<(Workspace, Workspace)> {
        let name = validate_workspace_name(name)?;
        self.mutate(|st, now| {
            let i = live_index(st, id)?;
            let before = st.workspaces[i].clone();
            if before.name != name {
                let tree = st.tree();
                name_is_free(&tree, tree.parent(id), &name, Some(id))?;
                let at = after(now, Some(&before.name_at));
                (st.workspaces[i].name, st.workspaces[i].name_at) = (name.clone(), at.clone());
                push_change(st, &at, ChangeKind::WorkspaceRenamed { workspace: id.to_string(), name });
            }
            Ok((before, st.workspaces[i].clone()))
        })
    }

    /// Moves a workspace with everything in it under `parent` (`None`: to the top level). Returns it before and after.
    pub fn move_workspace(&self, id: &str, parent: Option<&str>) -> Result<(Workspace, Workspace)> {
        self.mutate(|st, now| {
            let i = live_index(st, id)?;
            let before = st.workspaces[i].clone();
            let tree = st.tree();
            target(&tree, parent)?;
            if parent.is_some_and(|p| tree.within(p, id)) {
                return Err(Error::WorkspaceCycle(id.to_string()));
            }
            if tree.parent(id) != parent {
                name_is_free(&tree, parent, &before.name, Some(id))?;
                if parent.map_or(0, |p| tree.path(p).len()) + tree.height(id) > MAX_WORKSPACE_DEPTH {
                    return Err(Error::WorkspaceLimit { what: "levels of workspaces", most: MAX_WORKSPACE_DEPTH });
                }
                settle(st, &tree, now);
                set_parent(st, i, parent.map(str::to_string), now);
                // A cycle that only tombstones close is not seen above.
                if st.tree().parent(id) != parent {
                    return Err(Error::WorkspaceCycle(id.to_string()));
                }
            }
            Ok((before, st.workspaces[i].clone()))
        })
    }

    /// Deletes a workspace for good; everything in it is one level up afterwards. `expected` is the content the person saw:
    /// when it is another one now, nothing happens ([`Error::WorkspaceChanged`]).
    pub fn delete_workspace(&self, id: &str, by: &str, expected: Option<&WorkspaceContent>) -> Result<WorkspaceDeletion> {
        let by = validate_text("user identifier", by)?;
        self.mutate(|st, now| {
            live_index(st, id)?;
            let tree = st.tree();
            let content = content_of(st, &tree, id);
            let same = |a: &[String], b: &[String]| a.iter().collect::<BTreeSet<_>>() == b.iter().collect::<BTreeSet<_>>();
            if expected.is_some_and(|e| !(same(&e.systems, &content.systems) && same(&e.hosts, &content.hosts) && same(&e.children, &content.children))) {
                return Err(Error::WorkspaceChanged(id.to_string()));
            }
            let moved_to = tree.parent(id).map(str::to_string);
            // The systems of this workspace are one level up afterwards: a prefix used there refuses the deletion.
            for s in st.systems.iter().filter(|s| s.workspace.as_deref().and_then(|w| tree.effective(w)) == Some(id)) {
                if let Some(other) = crate::prefix_holder(st, &s.prefix, moved_to.as_deref(), Some(&s.id)) {
                    return Err(Error::PrefixUsed { prefix: other.prefix.clone(), system: other.id.clone(), name: other.name.clone() });
                }
            }
            settle(st, &tree, now);
            let workspace = st.workspaces.remove(live_index(st, id)?);
            st.deleted_workspaces.push(DeletedWorkspace { id: id.to_string(), moved_to: moved_to.clone(), deleted_at: now.to_string(), deleted_by: Some(by.clone()) });
            push_change(st, now, ChangeKind::WorkspaceDeleted { workspace: id.to_string(), moved_to: moved_to.clone(), deleted_by: by });
            Ok(WorkspaceDeletion { workspace, moved_to, content })
        })
    }

    /// Puts a system into a workspace, or into none. Returns the workspace it was in before, as it was read.
    pub fn set_system_workspace(&self, system: &str, workspace: Option<&str>) -> Result<Option<String>> {
        self.mutate(|st, now| {
            let i = system_index(st, system)?;
            let tree = st.tree();
            target(&tree, workspace)?;
            let before = st.systems[i].workspace.as_deref().and_then(|w| tree.effective(w)).map(str::to_string);
            // The prefix of a system is unique within its workspace: nothing is moved into a place that uses it.
            if let Some(other) = crate::prefix_holder(st, &st.systems[i].prefix, workspace, Some(system)) {
                return Err(Error::PrefixUsed { prefix: other.prefix.clone(), system: other.id.clone(), name: other.name.clone() });
            }
            put_system(st, i, workspace.map(str::to_string), now);
            Ok(before)
        })
    }

    /// As [`Registry::set_system_workspace`], for a host (a cluster, a cloud account) in no system. One in a system is
    /// [`Error::HostFollowsSystems`].
    pub fn set_host_workspace(&self, host: &str, workspace: Option<&str>) -> Result<Option<String>> {
        self.mutate(|st, now| {
            let i = host_index(st, host)?;
            if !st.hosts[i].systems.is_empty() {
                return Err(Error::HostFollowsSystems(host.to_string()));
            }
            let tree = st.tree();
            target(&tree, workspace)?;
            let before = st.hosts[i].workspace.as_deref().and_then(|w| tree.effective(w)).map(str::to_string);
            put_host(st, i, workspace.map(str::to_string), now);
            Ok(before)
        })
    }

    /// Takes over what the server has. Nothing is added to the change list: the cores that made the changes sent them. The
    /// server's value of a field wins when its time is equal to or later than the local one, so a local change that is not
    /// sent yet stays. Workspaces the server does not list stay too, for the same reason. An entry that fails the checks is
    /// skipped (a time is written exactly as this crate writes it, in UTC with milliseconds), and so is a system this core does
    /// not have. Returns whether anything changed.
    pub fn sync_workspaces(&self, from: &WorkspaceDownload) -> Result<bool> {
        let id = |s: &str| check_uuid(s).ok();
        // `Some(None)`: no identifier was given; `None`: a bad one.
        let optional = |s: &Option<String>| s.as_deref().map_or(Some(None), |s| id(s).map(Some));
        let time = |s: &str| parse_time(s).map(rfc3339);
        self.mutate(|st, _| {
            let mut changed = false;
            for d in &from.deleted {
                let (Some(id), Some(moved_to), Some(deleted_at)) = (id(&d.id), optional(&d.moved_to), time(&d.deleted_at)) else { continue };
                st.workspaces.retain(|w| w.id != id);
                // The earliest deletion counts.
                match st.deleted_workspaces.iter_mut().find(|o| o.id == id) {
                    Some(o) if o.deleted_at < deleted_at || (o.deleted_at == deleted_at && o.moved_to == moved_to) => {}
                    Some(o) => {
                        (o.moved_to, o.deleted_at) = (moved_to, deleted_at);
                        changed = true;
                    }
                    None => {
                        st.deleted_workspaces.push(DeletedWorkspace { id, moved_to, deleted_at, deleted_by: None });
                        changed = true;
                    }
                }
            }
            for w in &from.workspaces {
                let (Some(id), Ok(name), Some(parent)) = (id(&w.id), validate_workspace_name(&w.name), optional(&w.parent)) else { continue };
                let (Some(name_at), Some(parent_at)) = (time(&w.name_at), time(&w.parent_at)) else { continue };
                if st.deleted_workspaces.iter().any(|d| d.id == id) {
                    continue;
                }
                match st.workspaces.iter_mut().find(|o| o.id == id) {
                    Some(o) => {
                        let before = o.clone();
                        if name_at.cmp(&o.name_at) != Ordering::Less {
                            (o.name, o.name_at) = (name, name_at);
                        }
                        if parent_at.cmp(&o.parent_at) != Ordering::Less {
                            (o.parent, o.parent_at) = (parent, parent_at);
                        }
                        changed |= *o != before;
                    }
                    None => {
                        let created_at = time(&w.created_at).unwrap_or_else(|| name_at.clone());
                        let created_by = validate_text("user identifier", &w.created_by).unwrap_or_default();
                        st.workspaces.push(Workspace { id, name, parent, created_at, created_by, name_at, parent_at });
                        changed = true;
                    }
                }
            }
            for s in &from.systems {
                let (Some(workspace), Some(at)) = (optional(&s.workspace), time(&s.at)) else { continue };
                let Some(o) = st.systems.iter_mut().find(|o| o.id.eq_ignore_ascii_case(&s.system)) else { continue };
                if o.workspace_at.as_ref().is_none_or(|old| at >= *old) {
                    changed |= o.workspace != workspace || o.workspace_at.as_ref() != Some(&at);
                    (o.workspace, o.workspace_at) = (workspace, Some(at));
                }
            }
            Ok(changed)
        })
    }
}
