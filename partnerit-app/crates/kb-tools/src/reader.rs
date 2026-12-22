//! Who reads: the registry and the catalogue as the launch of a call may see them (design `workspaces`, section 5).
//!
//! An agent in a workspace sees the records of its workspace and the ones the person allowed it to connect to. Everything
//! that goes to an agent is made from its [`View`] and from [`KnowledgeLayer::seen`]. The documents on disk, the order of a
//! record's placements, the switches of the collection and the audit log are the application's and the person's: they need
//! the whole record, which is [`KnowledgeLayer::stored`], and nothing of that goes to an agent.

use std::collections::BTreeSet;
use std::sync::Arc;

use partnerit_identity::ConversationId;
use partnerit_kb::{Catalog, HostInfo, Limits, Sight, SystemInfo};
use partnerit_mcp::{CallContext, LaunchScope, ToolError};
use partnerit_systems::{Host, RecordKind, Standing, View};

use crate::collect::Refusal;
use crate::kube::Asker;
use crate::layer::{clean, host_label, KnowledgeLayer};
use crate::tools::fail;

/// Tells what a launch may see and reach, for the parts that are not called with a [`CallContext`].
pub type LaunchScopes = Arc<dyn Fn(&ConversationId) -> LaunchScope + Send + Sync>;

/// The protocols of the question about a cluster and about an account.
pub(crate) const KUBERNETES: &str = "kubernetes";
pub(crate) const CLOUD: &str = "cloud";

/// The code of an answer about a record of another workspace.
pub(crate) const OUTSIDE: &str = "outside_workspace";

/// The catalogue of one reader, with what it may not see of the records in it.
pub(crate) struct Seen {
    pub catalog: Catalog,
    limits: Option<Limits>,
}

impl Seen {
    pub fn sight(&self) -> Sight<'_> {
        Sight { catalog: &self.catalog, limits: self.limits.as_ref() }
    }
}

/// The names of a view, each checked for secrets.
pub(crate) fn names(view: &View) -> Catalog {
    let c = view.catalog();
    Catalog {
        systems: c.systems.into_iter().map(|s| SystemInfo { id: s.id, name: clean(&s.name), role: None, areas: s.areas }).collect(),
        hosts: c.hosts.into_iter().map(|h| HostInfo { name: h.shown_name().map(clean), id: h.id, systems: h.systems, kind: h.kind, scopes: h.scopes }).collect(),
    }
}

/// Whether the record is only permitted for this conversation: its technical facts are shown, and nothing of its systems.
pub(crate) fn granted(view: &View, record: &str) -> bool {
    view.standing(record) == Some(Standing::Granted)
}

/// The one sentence that stands where the systems, notes and issues of a permitted record would be.
pub(crate) fn granted_text(kind: RecordKind) -> String {
    format!("This {} is not in your workspace; the person allowed you to use it in this conversation. Its systems, notes and issues are not shown.", kind.label())
}

/// The refusal of what would place a permitted record, or write about its systems.
pub(crate) fn granted_refusal(h: &Host) -> ToolError {
    fail(
        OUTSIDE,
        format!(
            "{} is not in your workspace; the person only allowed you to use it in this conversation. Nothing was changed. The person places it in a system, or in your workspace, in the window. What you learn about the {} itself goes to kb_fact.",
            host_label(h),
            h.kind.label()
        ),
    )
}

/// The scope of the one who asks; the person and the core have no workspace and see everything.
pub(crate) fn scope_by(by: Asker<'_>) -> LaunchScope {
    match by {
        Asker::Agent(c) => c.scope.clone(),
        Asker::Core | Asker::Person => LaunchScope::default(),
    }
}

impl KnowledgeLayer {
    /// Sets how the layer learns the scope of a launch where no tool call carries it: after a connect. Once. Without it such a
    /// launch counts as one without a workspace.
    pub fn set_launch_scopes(&self, scopes: LaunchScopes) -> bool {
        self.scopes.set(scopes).is_ok()
    }

    pub(crate) fn scope_of(&self, who: &ConversationId) -> LaunchScope {
        self.scopes.get().map(|f| f(who)).unwrap_or_default()
    }

    /// The registry as a launch sees it.
    pub(crate) fn view_of(&self, scope: &LaunchScope) -> View {
        self.systems.view(scope.workspace.as_deref(), &scope.granted)
    }

    pub(crate) fn view(&self, ctx: &CallContext) -> View {
        self.view_of(&ctx.scope)
    }

    /// The view of the person and of the application itself: everything.
    pub(crate) fn whole(&self) -> View {
        self.systems.view(None, &[])
    }

    /// The registry itself, for the person's commands in the window (`person`) and for the work of the application on whole
    /// records: what the files of this core say against the links, the checks, and the collections. What an agent is told of
    /// that work comes from its view.
    pub(crate) fn registry(&self) -> &Arc<partnerit_systems::Registry> {
        self.systems.person()
    }

    /// The registry as the one who asks sees it.
    pub(crate) fn view_by(&self, by: Asker<'_>) -> View {
        self.view_of(&scope_by(by))
    }

    /// The record with every system it is in, also those an agent may not see.
    pub(crate) fn stored(&self, record: &str) -> Option<Host> {
        // person(): for the documents, the placement of notes, the switches, the audit log and the question whether a record is
        // shared. No caller puts any of it into an answer to an agent.
        self.systems.person().host(record)
    }

    /// Whether the record also belongs to systems that the view does not have.
    pub(crate) fn shared_outside(&self, view: &View, shown: &Host) -> bool {
        view.workspace().is_some() && self.stored(&shown.id).is_some_and(|h| h.systems.len() > shown.systems.len())
    }

    /// The catalogue and the limits of a view; without a workspace there are none.
    pub(crate) fn seen(&self, view: &View) -> Seen {
        let catalog = names(view);
        if view.workspace().is_none() {
            return Seen { catalog, limits: None };
        }
        let mut limits = Limits::default();
        for h in view.hosts() {
            if granted(view, &h.id) {
                limits.granted.insert(h.id.clone());
            }
            if granted(view, &h.id) || self.shared_outside(view, &h) {
                limits.partial.insert(h.id);
            }
        }
        let areas: BTreeSet<String> = catalog.systems.iter().flat_map(|s| s.areas.iter().cloned()).collect();
        limits.areas = areas.into_iter().filter(|a| view.has_area(a)).collect();
        Seen { catalog, limits: Some(limits) }
    }

    /// Whether the agent may work in the session. Without a gate nobody can tell for an agent in a workspace, so it may not.
    pub(crate) fn may_use_session(&self, who: &ConversationId, view: &View, protocol: &str, session: &str) -> bool {
        view.workspace().is_none() || self.gate.get().is_some_and(|g| g.usable(who, protocol, session))
    }

    /// Asks the person whether the agent may use records outside its workspace. `Ok`: `scope` has them now. The call's scope was
    /// read when it began, so it does not learn of the permission by itself.
    pub(crate) async fn ask_for_records(&self, who: &ConversationId, scope: &mut LaunchScope, protocol: &str, records: &[Host]) -> Result<(), String> {
        let ids: Vec<String> = records.iter().map(|h| h.id.clone()).collect();
        let Some(gate) = self.gate.get() else {
            return Err("This belongs to another workspace, and the application cannot ask the person about it now. Nothing was done with it. Tell the user.".into());
        };
        gate.records(who, protocol, &ids).await.map_err(|r| r.message)?;
        scope.granted.extend(ids);
        Ok(())
    }

    /// [`Self::ask_for_records`] where a context or a profile is linked: the view after the person's yes. The person's own
    /// request never gets here, because their view has every record.
    pub(crate) async fn ask_to_link(&self, by: Asker<'_>, scope: &mut LaunchScope, protocol: &str, records: &[Host]) -> Result<View, Refusal> {
        if let Asker::Agent(caller) = by {
            self.ask_for_records(&caller.conversation, scope, protocol, records).await.map_err(|m| Refusal::new(OUTSIDE, m))?;
        }
        Ok(self.view_of(scope))
    }
}
