//! What contacts a cluster: the live check of a context, linking a context to a cluster of the registry, and the collection
//! of a cluster (job-iwj4.4; design `cloud-systems`, sections 4, 5 and 7).
//!
//! A cluster is contacted in three cases and in no other:
//! 1. someone links a context to it ([`KnowledgeLayer::link_context`]);
//! 2. an agent asks for a system of a linked cluster and the last check is older than [`crate::Options::freshness`] (24 hours), or the
//!    last check did not end well ([`KnowledgeLayer::ensure_checked`]);
//! 3. an explicit collection ([`KnowledgeLayer::collect_cluster`]).
//!
//! A check asks for the version, the UID of `kube-system`, the public certificate authority and the user name, and
//! [`partnerit_systems::Registry::observe_cluster`] says which cluster that is. What the registry cannot tell stays with the person:
//! the binding becomes `ambiguous` and nothing is recorded on any cluster.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use partnerit_audit::{Context, Event};
use partnerit_kb::{kubernetes as k8s, BindingInput, ParseResult, RunOutcome, Value, Versions};
use partnerit_systems::{Adder, AmbiguityReason, ClusterAddition, ClusterEvidence, ClusterObservation, Host, Provider, Recognised, RecordKind, View};
use serde::Serialize;
use serde_json::json;
use time::OffsetDateTime;

use crate::collect::{CollectorReport, Refusal, Status};
use crate::kube::{Answer, Asker, CommandRun, LinkedContext, Named, Trouble};
use crate::layer::{clean, host_label, parse_ts, KnowledgeLayer};
use crate::reader::{scope_by, KUBERNETES};

/// The kind of the audit record of a context that was linked to a cluster.
pub const LINKED_KIND: &str = "kb_cluster_linked";

/// Longest time a tool call waits for the checks of [`KnowledgeLayer::ensure_checked`].
const CHECK_BUDGET: Duration = Duration::from_secs(12);
/// A context whose last check failed is tried again after this time.
const RETRY: Duration = Duration::from_secs(60);
/// Most `kubectl` processes of one collection. A scope has no size limit, so a part that reads a place at a time (a namespace, a region) raises this by what it needs ([`Run::allow`]); the time of the collection still ends it, and what was not read is reported.
const MAX_COMMANDS: usize = 80;
/// Longest text of the rights of a binding (the knowledge base accepts 1000 bytes).
const MAX_RIGHTS: usize = 1000;

/// What a live check of one context found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContextCheck {
    pub config: String,
    pub context: String,
    /// The cluster the context reaches now; another one than before when it was pointed at another known cluster.
    pub record: String,
    /// The state of the binding (see [`crate::kube`]).
    pub state: &'static str,
    /// What it means and what to do, for an agent and the person.
    pub message: String,
}

/// What the person said about a cluster that the registry cannot tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision<'a> {
    /// It is this record: rebuilt, moved or restored.
    Same(&'a str),
    /// It is another cluster than the known ones.
    Another,
}

/// Why a context cannot be linked until the person decides, and what they need for it: which records are meant, and what the
/// check found that is the same and what differs. Values are never repeated here (a UID is not shown).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Undecided {
    /// `rebuilt` (another cluster answers at the address of known ones), `restored_copy` (the cluster's UID at another
    /// address, and its certificate authority does not confirm it: another one, or not read), `address_only`
    /// (only the address agrees) or `several` (several records match equally well).
    pub reason: &'static str,
    /// The records that may be this cluster (ids), best first.
    pub records: Vec<String>,
    /// The API address the context names, reduced as the registry keeps it.
    pub address: String,
    /// What the check found equal to the records: `address`, `uid`.
    pub same: Vec<&'static str>,
    /// What differs from them: `uid`, `address`, `authority`.
    pub differs: Vec<&'static str>,
    /// What could not be compared because the account may not read it: `uid`, `authority`.
    pub not_read: Vec<&'static str>,
}

/// A context to link.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkRequest<'a> {
    pub context: &'a str,
    /// Its file, absolute or `~/...`; needed when several files have a context of this name, or when the file is not among
    /// those the core searches.
    pub config: Option<&'a str>,
    /// The label of a new record; default the name of the context.
    pub name: Option<&'a str>,
    pub provider: Option<Provider>,
    /// The agent that adds the cluster, `None` for the person.
    pub adder: Option<Adder<'a>>,
    /// Only from the person.
    pub decision: Option<Decision<'a>>,
}

/// A linked context.
#[derive(Debug, Clone)]
pub struct Linked {
    pub record: Host,
    /// The registry had no such cluster. The caller announces it ([`KnowledgeLayer::announce_host`]) when an agent did it,
    /// after it has placed the cluster: the window asks the person to place one that has no system.
    pub created: bool,
    /// Whether the check read the UID; without it the identity of the cluster is not confirmed.
    pub identified: bool,
    /// `None` only when the knowledge base could not store the link.
    pub context: Option<LinkedContext>,
}

/// What to collect.
#[derive(Debug, Clone, Default)]
pub struct ClusterRequest {
    /// Only the namespaces of this system (id); `None`: of every system of the cluster.
    pub system: Option<String>,
    /// A context of this name; `None`: the best one that is linked.
    pub context: Option<String>,
    /// Only these collectors; `None`: all.
    pub collectors: Option<Vec<String>>,
    /// Also what is younger than 24 hours.
    pub refresh: bool,
}

/// The result of a collection of a cluster.
#[derive(Debug, Clone, Serialize)]
pub struct ClusterReport {
    pub record: String,
    pub label: String,
    /// The check of the context, when one was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<ContextCheck>,
    /// `collected`, `partial`, `nothing_to_run`, `disabled`, or `not_collected` (the state of the context says why).
    pub outcome: &'static str,
    pub message: String,
    pub collectors: Vec<CollectorReport>,
    /// Every command, in order. For the person and the audit; an agent of one system must not see the other namespaces.
    pub commands: Vec<CommandRun>,
    pub seconds: f64,
}

/// What a check read.
struct Probe {
    versions: Versions,
    uid: Option<String>,
    authority: Option<String>,
    user: Option<String>,
}

fn now() -> String {
    partnerit_audit::format_rfc3339_millis(OffsetDateTime::now_utc())
}

fn provider_of(distribution: Option<&str>) -> Option<Provider> {
    match distribution? {
        "eks" => Some(Provider::Aws),
        "aks" => Some(Provider::Azure),
        "gke" => Some(Provider::Gcp),
        _ => None,
    }
}

impl Probe {
    fn evidence(&self, c: &Named) -> Result<ClusterEvidence, String> {
        let server = c.context.server.as_deref().ok_or("the configuration file does not give a readable address of the context's API server")?;
        ClusterEvidence::new(server, self.uid.as_deref(), self.authority.as_deref()).map_err(|e| e.to_string())
    }
}

/// A run of commands for one context, with its time and the number of its processes.
struct Run<'a> {
    by: Asker<'a>,
    record: Option<&'a Host>,
    until: Instant,
    commands: Vec<CommandRun>,
    /// Why nothing more runs.
    stopped: Option<Trouble>,
    out_of_budget: bool,
    max_commands: usize,
}

impl<'a> Run<'a> {
    fn new(by: Asker<'a>, record: Option<&'a Host>, budget: Duration) -> Self {
        Run { by, record, until: Instant::now() + budget, commands: Vec::new(), stopped: None, out_of_budget: false, max_commands: MAX_COMMANDS }
    }

    /// Room for `more` commands on top of those that ran: a scope with many places needs one or two for each.
    fn allow(&mut self, more: usize) {
        self.max_commands = self.max_commands.max(self.commands.len() + more);
    }

    /// `None` when the run is over; the reason is in the run.
    async fn ask(&mut self, layer: &KnowledgeLayer, collector: &str, args: Vec<String>) -> Option<Answer> {
        if self.stopped.is_some() || self.out_of_budget {
            return None;
        }
        let left = self.until.saturating_duration_since(Instant::now());
        if left < Duration::from_secs(1) || self.commands.len() >= self.max_commands {
            self.out_of_budget = true;
            return None;
        }
        let a = layer.kubectl(self.by, self.record, collector, &args, left, self.commands.is_empty()).await;
        self.commands.push(a.run.clone());
        self.stopped = a.trouble.clone().filter(Trouble::ends_the_run);
        Some(a)
    }
}

impl KnowledgeLayer {
    /// Asks the cluster behind a context who it is. The error is what stands in the way; a UID or an authority the account may
    /// not read is none.
    async fn probe(&self, run: &mut Run<'_>, c: &Named, namespaces: &[String]) -> Result<Probe, Trouble> {
        let config = self.config_path(&c.config).ok_or_else(|| Trouble::Failed("the configuration file has no absolute path".into()))?;
        let reach = k8s::Reach { config: &config, context: &c.context.name };
        let no_time = || Trouble::Failed("there was no time left for the check".into());
        let a = run.ask(self, k8s::K8S_IDENTITY, reach.version()).await.ok_or_else(no_time)?;
        let mut versions = k8s::parse_versions(&a.out.stdout);
        // `/version` may be closed to the account while the rest answers.
        if let Some(t) = a.trouble.filter(|t| *t != Trouble::NotReadable) {
            return Err(t);
        }
        if versions.distribution.is_none() && c.context.server.as_deref().is_some_and(|s| s.contains(".azmk8s.io")) {
            versions.distribution = Some("aks");
        }
        // A UID that was not read because of anything else than missing rights says nothing about the cluster, and must not
        // look like "the account may not read it".
        let uid = match run.ask(self, k8s::K8S_IDENTITY, reach.uid()).await.ok_or_else(no_time)?.text() {
            Ok(text) => Some(k8s::parse_uid(&text).ok_or_else(|| Trouble::Failed("the cluster gave no usable UID of the namespace kube-system".into()))?),
            Err(Trouble::NotReadable) => None,
            Err(t) => return Err(t),
        };
        let mut authority = None;
        let places: BTreeSet<&str> = c.context.namespace.as_deref().into_iter().chain(namespaces.first().map(String::as_str)).collect();
        for ns in places.into_iter().chain(["default"]) {
            match run.ask(self, k8s::K8S_IDENTITY, reach.authority(ns)).await.map(Answer::text) {
                Some(Ok(pem)) => authority = k8s::authority_fingerprint(&pem),
                Some(Err(Trouble::NotReadable | Trouble::NotFound)) => {}
                _ => break,
            }
            if authority.is_some() {
                break;
            }
        }
        // What a server says about its own authority proves nothing: it counts when the connection was checked with it. Without
        // that the authority is one that was not read, and the person decides about a known cluster at a new address.
        if let Some(said) = authority.take() {
            let bundle = run.ask(self, k8s::K8S_CONFIG, reach.trusted_authority()).await.and_then(|a| a.text().ok());
            authority = Some(said).filter(|f| bundle.is_some_and(|b| k8s::trusts(&b, f)));
        }
        let user = run.ask(self, k8s::K8S_RIGHTS, reach.whoami()).await.and_then(|a| a.text().ok()).and_then(|t| k8s::parse_user(&t));
        if let Some(t) = run.stopped.clone() {
            return Err(t);
        }
        Ok(Probe { versions, uid, authority, user })
    }

    /// The context answered and is this cluster: the binding, the facts of its identity, and that this core reaches it.
    fn confirmed(&self, by: Asker<'_>, cluster: &Host, c: &Named, p: &Probe) -> Host {
        self.write_binding(
            cluster,
            &c.config,
            &c.context.name,
            BindingInput {
                server: c.context.server.clone(),
                identity: p.user.clone(),
                client_version: p.versions.client.clone(),
                state: Some("ok".into()),
                verified_at: Some(now()),
                last_used: matches!(by, Asker::Agent(_)).then(|| now()[..10].to_string()),
                command: "kubectl --context <context> version; get namespace kube-system; auth whoami".into(),
                ..BindingInput::default()
            },
        );
        let identity = k8s::identity_facts(&p.versions, p.uid.as_deref());
        if let Err(e) = self.kb.record_covering(&cluster.id, &identity, Some(0), None, &|_| identity.complete) {
            eprintln!("[PartnerIT] the identity of the cluster {} could not be recorded: {e}", cluster.short_id());
        }
        if let Some(core) = self.core.get() {
            if let Err(e) = self.registry().record_reach(&cluster.id, core) {
                eprintln!("[PartnerIT] the core could not be recorded for the cluster {}: {e}", cluster.short_id());
            }
        }
        let cluster = self.stored(&cluster.id).unwrap_or_else(|| cluster.clone());
        self.write_documents(&cluster);
        cluster
    }

    fn audit_link(&self, by: Asker<'_>, record: &Host, c: &Named, how: &str, from: Option<&str>) {
        let (conversation, call) = Self::asked_by(by);
        let ctx = Context { user_id: self.user_id(), conversation, host_id: Some(record.id.clone()), ..Context::default() };
        let data = json!({"record": record.id, "name": host_label(record), "context": c.context.name, "config": c.config, "server": c.context.server, "how": how, "from": from, "by": by.name(), "call_id": call});
        let _ = self.audit.append(&ctx, Event::Unknown { kind: LINKED_KIND.into(), data });
    }

    /// Checks one context that is or was linked to `cluster`, and writes what came of it.
    async fn verify(&self, run: &mut Run<'_>, cluster: &Host, c: &Named, stored_server: Option<&str>) -> ContextCheck {
        let by = run.by;
        // An entry without a server was written by the person and never checked: nothing moved.
        let same_server = stored_server.is_none() || stored_server == c.context.server.as_deref();
        let result = |record: &Host, state, message| {
            if state != "ok" {
                self.failed_now(c);
            }
            ContextCheck { config: c.config.clone(), context: c.context.name.clone(), record: record.id.clone(), state, message }
        };
        let set = |state: &'static str| {
            if self.write_binding(cluster, &c.config, &c.context.name, BindingInput { state: Some(state.into()), command: "kubectl --context <context> version".into(), ..BindingInput::default() }) {
                self.write_documents(cluster);
            }
        };
        let found = match self.probe(run, c, &namespaces_of(cluster, None)).await {
            Ok(p) => p.evidence(c).and_then(|ev| self.registry().observe_cluster(&ev).map(|o| (p, o)).map_err(|e| e.to_string())).map_err(Trouble::Failed),
            Err(t) => Err(t),
        };
        let (p, observed) = match found {
            Ok(x) => x,
            Err(t) if same_server => {
                set(t.state());
                return result(cluster, t.state(), format!("{}. What is recorded about the cluster is from earlier checks.", t.message()));
            }
            // Nothing is known about the new server, so the binding stays what it is.
            Err(t) => return result(cluster, "moved", format!("{} and it could not be checked: {}.", moved_text(c, stored_server), t.message())),
        };
        match observed {
            ClusterObservation::Known { host, .. } | ClusterObservation::Unconfirmed { host } if host.id == cluster.id => {
                let host = self.confirmed(by, &host, c, &p);
                result(&host, "ok", "The cluster answered and is the recorded one.".into())
            }
            ClusterObservation::Known { host, .. } | ClusterObservation::Unconfirmed { host } => {
                // The context reaches another cluster that is known: the link follows it.
                if self.kb.binding_gone(&cluster.id, "k8s", &self.binding_id(c)).unwrap_or(false) {
                    self.write_documents(cluster);
                }
                let host = self.confirmed(by, &host, c, &p);
                self.audit_link(by, &host, c, "followed", Some(&cluster.id));
                let message = format!("The context {:?} now reaches another cluster: {}, not {}.", c.context.name, host_label(&host), host_label(cluster));
                result(&host, "ok", message)
            }
            // An account without any rights, at the server this context was checked at: nothing speaks against it.
            ClusterObservation::Ambiguous { hosts, reason: AmbiguityReason::AddressOnly } if stored_server.is_some() && same_server && p.uid.is_none() && hosts.len() == 1 && hosts[0].id == cluster.id && (p.authority.is_none() || cluster.authorities.is_empty()) => {
                let host = self.confirmed(by, cluster, c, &p);
                result(&host, "ok", "The cluster answered at the recorded address. The account of this context may not read the cluster's identity, so it is not confirmed.".into())
            }
            ClusterObservation::Unknown if !same_server => {
                set("moved");
                result(cluster, "moved", format!("{}: a cluster that is not known. Nothing about it was recorded. Do not use this context for {}; ask the person what it is for now.", moved_text(c, stored_server), host_label(cluster)))
            }
            _ => {
                set("ambiguous");
                result(cluster, "ambiguous", format!("The cluster behind the context {:?} is not clearly {}: it was rebuilt, restored from a copy, or the address belongs to another cluster now. Ask the person, who decides it in PartnerIT; until then do not use this context for this cluster.", c.context.name, host_label(cluster)))
            }
        }
    }

    fn binding_id(&self, c: &Named) -> String {
        partnerit_kb::binding_id(&self.core_label().0, &c.config, &c.context.name)
    }

    /// The linked contexts of a cluster with what their file says now. Without one, a context that was renamed: the only
    /// unlinked one at the server of a context that left its file.
    fn candidates(&self, cluster: &Host) -> Vec<(Named, Option<String>, Option<LinkedContext>)> {
        let linked = self.linked_contexts_of(cluster);
        if !linked.is_empty() {
            return linked.into_iter().filter_map(|l| self.found_contexts(|f, c| f == l.config && c.name == l.context).pop().map(|n| (n, l.server.clone(), Some(l)))).collect();
        }
        let servers: BTreeSet<String> = self.own_bindings(cluster, true).into_iter().filter_map(|e| e.binding.and_then(|b| b.server)).collect();
        let others: BTreeSet<(String, String)> = self.linked_contexts().into_iter().map(|l| (l.config, l.context)).collect();
        servers
            .into_iter()
            .filter_map(|s| match &self.found_contexts(|f, c| c.server.as_deref() == Some(&s) && !others.contains(&(f.to_string(), c.name.clone())))[..] {
                [one] => Some((one.clone(), Some(s), None)),
                _ => None,
            })
            .collect()
    }

    /// Before the knowledge of a system is given to an agent: checks the contexts of its cluster whose last check is older
    /// than 24 hours or did not end well, within [`CHECK_BUDGET`]. Returns what was checked; nothing is a failure of the call. Does
    /// nothing when the person switched the collection of this cluster off.
    ///
    /// A context that waited for a person is not tried again by itself for 24 hours: its plugin could open a browser
    /// each time. An explicit collection tries it.
    pub async fn ensure_checked(&self, by: Asker<'_>, cluster: &Host) -> Vec<ContextCheck> {
        // The work is on the whole record; what the checks say is made for the one who asks.
        let cluster = &self.stored(&cluster.id).unwrap_or_else(|| cluster.clone());
        let view = self.view_by(by);
        if self.kube_setup().is_none() || cluster.kind != RecordKind::Cluster || self.settings.effective(&cluster.id, &cluster.systems).switches.collection_disabled {
            return Vec::new();
        }
        self.discover_contexts(by).await;
        let lock = self.cluster_lock(&cluster.id);
        let _one = lock.lock().await;
        let mut run_until = Instant::now() + CHECK_BUDGET;
        let mut out = Vec::new();
        for (named, server, linked) in self.candidates(cluster) {
            let state = linked.as_ref().and_then(|l| l.state.as_deref());
            let fresh = linked.as_ref().and_then(|l| l.verified_at.as_deref()).is_some_and(|t| younger(t, self.options.freshness));
            let wait = match state {
                Some("ok") if fresh => continue,
                Some("needs_person") => self.options.freshness,
                Some("ok") | None => Duration::ZERO,
                _ => RETRY,
            };
            // A renamed context that was another cluster's after all.
            let wait = if linked.is_none() { RETRY } else { wait };
            if self.last_failure(&named).is_some_and(|t| t < wait) {
                continue;
            }
            let left = run_until.saturating_duration_since(Instant::now());
            if left < Duration::from_secs(1) {
                break;
            }
            let mut run = Run::new(by, Some(cluster), left);
            let check = self.verify_candidate(&mut run, cluster, &named, server.as_deref(), linked.is_some()).await;
            if check.as_ref().is_some_and(|c| c.state == "needs_person") {
                // The whole budget may be gone; the next context still gets a short try.
                run_until = run_until.max(Instant::now() + Duration::from_secs(5));
            }
            out.extend(check.map(|c| self.check_for(&view, cluster, c)));
        }
        out
    }

    /// Checks one linked context now, whatever its age: an agent or the person asked for exactly this one. `None` when the
    /// person switched the collection of the cluster off, or the context left its file.
    pub async fn check_now(&self, by: Asker<'_>, cluster: &Host, config: &str, context: &str) -> Option<ContextCheck> {
        let cluster = &self.stored(&cluster.id).unwrap_or_else(|| cluster.clone());
        if self.kube_setup().is_none() || self.settings.effective(&cluster.id, &cluster.systems).switches.collection_disabled {
            return None;
        }
        self.discover_contexts(by).await;
        let lock = self.cluster_lock(&cluster.id);
        let _one = lock.lock().await;
        let (named, server, linked) = self.candidates(cluster).into_iter().find(|(n, ..)| n.config == config && n.context.name == context)?;
        let mut run = Run::new(by, Some(cluster), CHECK_BUDGET);
        let check = self.verify_candidate(&mut run, cluster, &named, server.as_deref(), linked.is_some()).await;
        check.map(|c| self.check_for(&self.view_by(by), cluster, c))
    }

    /// A check as the one who asked may read it. The link follows a context that reaches another known cluster; when that one is
    /// outside the view, nothing says which it is.
    fn check_for(&self, view: &View, asked: &Host, check: ContextCheck) -> ContextCheck {
        if check.record == asked.id || view.standing(&check.record).is_some() {
            return check;
        }
        let message = format!("The context {:?} now reaches a cluster outside your workspace, not {}. Do not use it. When you need it, call kb_targets with `verify` and the name of the context: that asks the person.", check.context, host_label(asked));
        ContextCheck { record: asked.id.clone(), state: "moved", message, ..check }
    }

    /// [`KnowledgeLayer::verify`] for a linked context; a renamed one becomes a link only when the cluster is the same.
    async fn verify_candidate(&self, run: &mut Run<'_>, cluster: &Host, named: &Named, server: Option<&str>, linked: bool) -> Option<ContextCheck> {
        if linked {
            return Some(self.verify(run, cluster, named, server).await);
        }
        // Noted before the outcome is known: only the one good outcome below makes a link, which is not looked for again.
        self.failed_now(named);
        let p = self.probe(run, named, &namespaces_of(cluster, None)).await.ok()?;
        match self.registry().observe_cluster(&p.evidence(named).ok()?).ok()? {
            ClusterObservation::Known { host, .. } | ClusterObservation::Unconfirmed { host } if host.id == cluster.id => {
                let host = self.confirmed(run.by, &host, named, &p);
                self.audit_link(run.by, &host, named, "renamed", None);
                Some(ContextCheck { config: named.config.clone(), context: named.context.name.clone(), record: host.id.clone(), state: "ok", message: format!("The context of this cluster is called {:?} now.", named.context.name) })
            }
            _ => None,
        }
    }

    /// Links a context of this core to the cluster it reaches; a cluster the registry does not know is added. Contacts the
    /// cluster. A refusal says what stands in the way, and nothing was recorded.
    pub async fn link_context(&self, by: Asker<'_>, req: &LinkRequest<'_>) -> Result<Linked, Refusal> {
        if self.kube_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to kubeconfig files."));
        }
        if let (Asker::Agent(_), Some(file)) = (by, req.config) {
            if !self.known_config(file) {
                return Err(Refusal::new("unknown_kubeconfig", format!("The user has not added the file {:?} to PartnerIT, so it was neither read nor used. Nothing was contacted. Ask the user: when they want it, they add the file to KUBECONFIG in their shell's profile and start the core again. Without `kubeconfig` the core uses the files kb_targets lists.", clean(file))));
            }
        }
        self.discover_also(by, req.config).await;
        let mut scope = scope_by(by);
        let mut view = self.view_of(&scope);
        let found = self.contexts_in(&view);
        let same_file = |f: &str| req.config.is_none_or(|w| w == f || (self.config_path(w).is_some() && self.config_path(w) == self.config_path(f)));
        let named = match &self.found_contexts(|f, c| c.name == req.context && same_file(f))[..] {
            [one] => one.clone(),
            [] => {
                if let Some(p) = found.problems.iter().find(|p| same_file(&p.config)) {
                    return Err(Refusal::new(p.state, format!("{}: {}. Nothing was contacted.", p.config, p.message)));
                }
                let mut names: Vec<String> = found.contexts.iter().map(|c| format!("{} ({})", c.context, c.config)).collect();
                let more = names.len().saturating_sub(20);
                names.truncate(20);
                let names = if names.is_empty() { "none".to_string() } else { format!("{}{}", names.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() }) };
                return Err(Refusal::new("unknown_context", format!("This core has no such context. Its contexts: {names}. Nothing was contacted. Do not create a kubeconfig; ask the person when one is missing.")));
            }
            several => return Err(Refusal::new("context_ambiguous", format!("Several files have a context of this name: {}. Name the file too.", several.iter().map(|n| n.config.clone()).collect::<Vec<_>>().join(", ")))),
        };
        let here = |l: &LinkedContext| l.config == named.config && l.context == named.context.name;
        // The person is asked about a cluster of another workspace before it is contacted.
        if let Some(outside) = self.linked_contexts().into_iter().find(|l| here(l)).filter(|l| view.standing(&l.record).is_none()).and_then(|l| self.stored(&l.record)) {
            view = self.ask_to_link(by, &mut scope, KUBERNETES, &[outside]).await?;
        }
        // A context that is linked and checked already is not contacted again.
        if req.decision.is_none() {
            let known = self.linked_contexts_in(&view).into_iter().find(|l| here(l) && l.state.as_deref() == Some("ok") && l.server == named.context.server);
            if let Some((l, record)) = known.and_then(|l| view.host(&l.record).map(|h| (l, h))) {
                return Ok(Linked { identified: !record.awaits_identity(), record, created: false, context: Some(l) });
            }
        }
        for l in self.linked_contexts().iter().filter(|l| here(l)) {
            self.may_contact(by, &l.record)?;
        }
        let mut run = Run::new(by, None, Duration::from_secs(30));
        let p = self.probe(&mut run, &named, &[]).await.map_err(|t| Refusal::new(t.state(), format!("The context {:?} was not linked: {}.", named.context.name, t.message())))?;
        let evidence = p.evidence(&named).map_err(|e| Refusal::new("failed", format!("The context was not linked: {e}.")))?;
        if let Recognised::Outside(hosts) = view.recognise_cluster(&evidence) {
            view = self.ask_to_link(by, &mut scope, KUBERNETES, &hosts).await?;
        }
        // Another context of a cluster whose collection is off.
        if let Recognised::Visible(hosts) = view.recognise_cluster(&evidence) {
            hosts.iter().try_for_each(|h| self.may_contact(by, &h.id))?;
        }
        let registry = |e: partnerit_systems::Error| Refusal::new("registry_error", crate::tools::registry_failure(&e));
        let name = req.name.unwrap_or(&named.context.name);
        let provider = req.provider.or_else(|| provider_of(p.versions.distribution));
        let (record, created) = match req.decision {
            Some(Decision::Same(id)) => (self.registry().confirm_cluster(id, &evidence).map_err(registry)?, false),
            Some(Decision::Another) => (self.registry().create_cluster(&evidence, name, provider).map_err(registry)?, true),
            None => match view.add_cluster(&evidence, name, provider, req.adder).map_err(registry)? {
                ClusterAddition::Created(h) => (h, true),
                ClusterAddition::Found(ClusterObservation::Known { host, .. } | ClusterObservation::Unconfirmed { host }) => (host, false),
                ClusterAddition::Found(ClusterObservation::Rebuilt { hosts }) => {
                    let u = Undecided { reason: "rebuilt", records: hosts.iter().map(|h| h.id.clone()).collect(), address: evidence.address().to_string(), same: vec!["address"], differs: vec!["uid"], not_read: Vec::new() };
                    return Err(Refusal::new("cluster_rebuilt", format!("Another cluster answers at the address of {}: it was rebuilt, or the address belongs to another cluster now. Nothing was recorded. The person decides it in PartnerIT.", labels(&hosts))).undecided(u));
                }
                ClusterAddition::Found(ClusterObservation::Ambiguous { hosts, reason }) => {
                    let mut u = Undecided { reason: "several", records: hosts.iter().map(|h| h.id.clone()).collect(), address: evidence.address().to_string(), same: Vec::new(), differs: Vec::new(), not_read: Vec::new() };
                    match reason {
                        AmbiguityReason::PossibleCopy => {
                            (u.reason, u.same) = ("restored_copy", vec!["uid"]);
                            // A loopback address may be the record's own. It is then no difference, and no sign of the same
                            // cluster either.
                            if hosts.iter().all(|h| !h.has_address(evidence.address())) {
                                u.differs.push("address");
                            }
                            // An authority that was read and has nothing to be compared with is in neither list.
                            if !evidence.has_authority() {
                                u.not_read.push("authority");
                            } else if hosts.iter().any(|h| !h.authorities.is_empty()) {
                                u.differs.push("authority");
                            }
                        }
                        AmbiguityReason::AddressOnly => {
                            (u.reason, u.same) = ("address_only", vec!["address"]);
                            if !evidence.identified() {
                                u.not_read.push("uid");
                            }
                            if !evidence.has_authority() {
                                u.not_read.push("authority");
                            }
                        }
                        AmbiguityReason::SeveralRecords => {}
                    }
                    return Err(Refusal::new("cluster_ambiguous", format!("It cannot be told whether this cluster is {}. Nothing was recorded. The person decides it in PartnerIT.", labels(&hosts))).undecided(u));
                }
                ClusterAddition::Found(ClusterObservation::Unknown) => return Err(Refusal::new("registry_error", "The registry gave no answer.")),
            },
        };
        // The context was linked to another cluster before.
        for old in self.linked_contexts().into_iter().filter(|l| l.config == named.config && l.context == named.context.name && l.record != record.id) {
            if let (Ok(true), Some(h)) = (self.kb.binding_gone(&old.record, "k8s", &old.binding), self.stored(&old.record)) {
                self.write_documents(&h);
            }
        }
        let record = self.confirmed(by, &record, &named, &p);
        self.audit_link(by, &record, &named, if created { "created" } else { "linked" }, None);
        let record = view.host(&record.id).unwrap_or(record);
        let context = self.linked_contexts_for(&record, &view).into_iter().find(|l| l.config == named.config && l.context == named.context.name);
        Ok(Linked { record, created, identified: p.uid.is_some(), context })
    }

    /// Runs the collectors of a cluster through one linked context: a check first, then the rights of the account, the additional
    /// API groups, the namespaces and the workloads in the namespaces of the systems. One at a time per cluster.
    pub async fn collect_cluster(&self, by: Asker<'_>, cluster: &str, req: &ClusterRequest) -> Result<ClusterReport, Refusal> {
        let started = Instant::now();
        let view = self.view_by(by);
        // The whole record: what one system's collection did not look at must not count as gone for the others.
        let cluster = self.stored(cluster).filter(|h| view.standing(&h.id).is_some()).filter(|h| h.kind == RecordKind::Cluster).ok_or_else(|| Refusal::new("not_a_cluster", "There is no such cluster in the registry."))?;
        if let Some(s) = req.system.as_ref().filter(|s| !cluster.systems.contains(s)) {
            return Err(Refusal::new("not_in_system", format!("The cluster {} does not belong to the system {}.", host_label(&cluster), clean(s))));
        }
        if let Some(unknown) = req.collectors.iter().flatten().find(|c| partnerit_kb::cluster_collector(c).is_none_or(|c| c.id == k8s::K8S_CONFIG)) {
            let ids: Vec<&str> = partnerit_kb::cluster_collectors().iter().map(|c| c.id).filter(|c| *c != k8s::K8S_CONFIG).collect();
            return Err(Refusal::new("unknown_collector", format!("{:?} is no collector of a cluster; there are {}.", clean(&unknown.chars().take(60).collect::<String>()), ids.join(", "))));
        }
        if self.kube_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to kubeconfig files."));
        }
        let mut report = ClusterReport { record: cluster.id.clone(), label: host_label(&cluster), check: None, outcome: "disabled", message: String::new(), collectors: Vec::new(), commands: Vec::new(), seconds: 0.0 };
        let switches = self.settings.effective(&cluster.id, &cluster.systems).switches;
        if switches.collection_disabled {
            report.message = "The person switched the collection of this cluster off. Nothing ran. Do not collect by hand instead.".into();
            return Ok(report);
        }
        self.discover_contexts(by).await;
        let lock = self.cluster_lock(&cluster.id);
        let _one = lock.lock().await;
        let mut candidates = self.candidates(&cluster);
        if let Some(wanted) = &req.context {
            candidates.retain(|(n, ..)| n.context.name == *wanted);
        }
        if candidates.is_empty() {
            let (_, advice) = self.reachable_from(&cluster);
            let what = if req.context.is_some() { "No context of this name on this core is linked to" } else { "No context on this core reaches" };
            return Err(Refusal::new("no_context", format!("{what} the cluster {}. {advice} Do not create a kubeconfig.", host_label(&cluster))));
        }
        let (named, server, linked) = candidates.remove(0);
        let mut run = Run::new(by, Some(&cluster), self.options.budget);
        report.check = self.verify_candidate(&mut run, &cluster, &named, server.as_deref(), linked.is_some()).await.map(|c| self.check_for(&view, &cluster, c));
        let usable = report.check.as_ref().is_some_and(|c| c.state == "ok" && c.record == cluster.id);
        if usable {
            self.collect_parts(&mut run, &view, &cluster, &named, req, &switches.disabled, &mut report).await;
        } else {
            report.outcome = "not_collected";
            report.message = format!("Nothing was collected. {}", report.check.as_ref().map_or("The only context at the cluster's address did not reach it.", |c| c.message.as_str()));
        }
        report.commands = std::mem::take(&mut run.commands);
        report.seconds = seconds(started);
        self.write_documents(&cluster);
        self.record_cluster_collected(by, &cluster, &named, &report);
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_parts(&self, run: &mut Run<'_>, view: &View, cluster: &Host, c: &Named, req: &ClusterRequest, disabled: &[String], report: &mut ClusterReport) {
        let config = self.config_path(&c.config).unwrap_or_default();
        let reach = k8s::Reach { config: &config, context: &c.context.name };
        let all = namespaces_of(cluster, None);
        // Only the systems of the one who asks are collected.
        let shown = view.host(&cluster.id).unwrap_or_else(|| cluster.clone());
        let wanted = namespaces_of(&shown, req.system.as_deref());
        let permitted = crate::reader::granted(view, &cluster.id);
        let no_names = if permitted { "the namespaces of this cluster belong to systems outside your workspace" } else { "no system of this cluster names its namespaces" };
        // A system with the whole cluster: facts of any namespace may be its own.
        let whole = cluster.systems.iter().any(|s| cluster.scope(s).is_empty());
        let no_scope = if shown.systems.is_empty() { !permitted } else { req.system.iter().chain(if req.system.is_none() { shown.systems.iter() } else { [].iter() }).any(|s| shown.scope(s).is_empty()) };
        // A namespace that this run did not look at keeps its facts, unless it left the scope of every system.
        let looked_at = |ns: Option<&str>, read: &[String]| ns.is_some_and(|n| read.iter().any(|r| r == n) || (!whole && !all.iter().any(|a| a == n)));
        let runs = self.kb.runs(&cluster.id);
        let facts: BTreeSet<String> = self.kb.facts(&cluster.id).into_iter().map(|f| f.key).collect();
        let rights = self.linked_contexts_of(cluster).into_iter().find(|l| l.config == c.config && l.context == c.context.name).and_then(|l| l.rights);
        let mut notes: Vec<String> = Vec::new();
        // The GitOps objects are the ones the workloads name as their owners, so they are read again with the workloads.
        let mut workloads_read = false;

        for def in partnerit_kb::cluster_collectors().iter().filter(|d| !matches!(d.id, k8s::K8S_CONFIG | k8s::K8S_IDENTITY)) {
            if req.collectors.as_ref().is_some_and(|l| !l.iter().any(|x| x == def.id)) {
                continue;
            }
            if disabled.iter().any(|d| d == def.id) {
                report.collectors.push(CollectorReport::new(def.id, Status::Skipped, Some("switched off by the person".into())));
                continue;
            }
            // A run stands for the whole record, so a namespace that was added since has no facts yet; the rights belong to
            // one context.
            let known = match def.id {
                k8s::K8S_RIGHTS => rights.as_ref().is_some_and(|r| r == "cluster-admin" || wanted.iter().all(|n| part(r, n).is_some())),
                k8s::K8S_WORKLOADS => wanted.iter().all(|n| facts.contains(&format!("ns[{n}].workload_count"))),
                k8s::K8S_ENTRY => wanted.iter().all(|n| facts.contains(&format!("ns[{n}].host_count"))),
                k8s::K8S_GITOPS => !workloads_read,
                k8s::K8S_NAMESPACES => wanted.iter().all(|n| facts.contains(&format!("ns[{n}].exists"))),
                _ => true,
            };
            if !req.refresh && known && runs.iter().any(|r| r.collector == def.id && r.complete && younger(&r.collected_at, self.options.freshness)) {
                report.collectors.push(CollectorReport::new(def.id, Status::Fresh, None));
                continue;
            }
            let t0 = Instant::now();
            let mut entry = CollectorReport::new(def.id, Status::Run, None);
            match def.id {
                k8s::K8S_RIGHTS => match self.read_rights(run, &reach, &wanted, &all, rights.as_deref()).await {
                    Ok((text, complete)) => {
                        self.write_binding(cluster, &c.config, &c.context.name, BindingInput { rights: Some(text), command: def.command.into(), ..BindingInput::default() });
                        // The rights stand in the binding; the run says when they were read.
                        let parsed = ParseResult { collector: def.id.into(), complete: complete && wanted.len() == all.len(), facts: vec![], unparsed: vec![], secrets: vec![] };
                        self.file(run.by, cluster, &parsed, Some(0), &|_| false, &mut entry);
                    }
                    Err(t) => fail(&mut entry, t.as_ref()),
                },
                k8s::K8S_API => match run.ask(self, def.id, reach.api_resources()).await {
                    // One aggregated API that does not answer ends the command with 1, with the rest of the list.
                    Some(a) if !a.out.stdout.trim().is_empty() => {
                        let parsed = k8s::parse_api(&a.out.stdout, a.out.exit_code);
                        self.file(run.by, cluster, &parsed, a.out.exit_code, &|_| parsed.complete, &mut entry);
                    }
                    a => fail(&mut entry, a.and_then(|a| a.trouble).as_ref()),
                },
                k8s::K8S_NAMESPACES => match run.ask(self, def.id, reach.namespaces()).await {
                    Some(a) if a.trouble.is_none() => {
                        let mut parsed = k8s::parse_namespaces(&a.out.stdout, a.out.exit_code, &wanted);
                        let read = parsed.complete;
                        parsed.complete &= wanted.len() == all.len();
                        self.file(run.by, cluster, &parsed, a.out.exit_code, &|k| read && (k == "k8s.ns.count" || looked_at(namespace(k), &wanted)), &mut entry);
                    }
                    a => fail(&mut entry, a.and_then(|a| a.trouble).as_ref()),
                },
                k8s::K8S_CLASSES => self.read_classes(run, &reach, cluster, &mut entry).await,
                k8s::K8S_GITOPS | k8s::K8S_ENTRY if wanted.is_empty() => entry = CollectorReport::new(def.id, Status::Skipped, Some(no_names.into())),
                k8s::K8S_GITOPS => self.read_gitops(run, &reach, cluster, &wanted, &all, whole, &mut entry).await,
                k8s::K8S_ENTRY => self.read_entries(run, &reach, cluster, &wanted, &all, whole, &mut entry).await,
                _ => {
                    if no_scope {
                        notes.push("Workloads are read only in the namespaces of a system: name the system's namespaces first.".into());
                    }
                    if wanted.is_empty() {
                        entry = CollectorReport::new(def.id, Status::Skipped, Some(no_names.into()));
                    } else {
                        let argocd = self.kb.facts(&cluster.id).iter().any(|f| f.key == "k8s.api[argoproj.io].kinds");
                        let mut parsed = ParseResult { collector: def.id.into(), complete: true, facts: vec![], unparsed: vec![], secrets: vec![] };
                        let (mut read, mut troubles) = (Vec::new(), Vec::new());
                        run.allow(2 * wanted.len());
                        for ns in &wanted {
                            let Some(a) = run.ask(self, def.id, reach.workloads(ns)).await else { break };
                            // Some of the four kinds may be closed to the account: the others are in the output.
                            let one = k8s::parse_workloads(&a.out.stdout, a.out.exit_code, ns, argocd);
                            if one.facts.is_empty() {
                                troubles.extend(a.trouble);
                            }
                            if one.complete {
                                read.push(ns.clone());
                            }
                            parsed.facts.extend(one.facts);
                            parsed.unparsed.extend(one.unparsed);
                            parsed.secrets.extend(one.secrets);
                        }
                        parsed.complete = read.len() == all.len();
                        if parsed.facts.is_empty() {
                            fail(&mut entry, troubles.first().or(run.stopped.as_ref()));
                        } else {
                            self.file(run.by, cluster, &parsed, Some(0), &|k| looked_at(namespace(k), &read), &mut entry);
                            entry.complete = Some(read.len() == wanted.len());
                            if read.len() < wanted.len() {
                                entry.reason = Some(format!("{} of {} namespaces were read completely", read.len(), wanted.len()));
                            }
                        }
                    }
                }
            }
            entry.seconds = seconds(t0);
            workloads_read |= def.id == k8s::K8S_WORKLOADS && entry.status == Status::Run;
            report.collectors.push(entry);
        }
        let count = |s: Status| report.collectors.iter().filter(|c| c.status == s).count();
        let (ran, failed, not_run) = (count(Status::Run), count(Status::Failed), count(Status::NotRun));
        report.outcome = match (ran + failed, failed + not_run) {
            (0, 0) => "nothing_to_run",
            (_, 0) => "collected",
            _ => "partial",
        };
        report.message = match report.outcome {
            "nothing_to_run" => "The cluster was checked. Every other part is younger than 24 hours, switched off or needs a namespace; `refresh` reads it again.".into(),
            _ => format!("{ran} part(s) read, {failed} failed, {not_run} not started."),
        };
        if let Some(t) = &run.stopped {
            notes.push(format!("Stopped early: {}.", t.message()));
        } else if run.out_of_budget {
            notes.push("Stopped early: the time or the number of commands of one collection was used up. Collect one system at a time.".into());
        }
        for n in notes {
            report.message.push(' ');
            report.message.push_str(&n);
        }
    }

    /// K4: the storage classes and the ingress classes, two commands of which one may be closed to the account.
    async fn read_classes(&self, run: &mut Run<'_>, reach: &k8s::Reach<'_>, cluster: &Host, entry: &mut CollectorReport) {
        let mut parsed = ParseResult { collector: k8s::K8S_CLASSES.into(), complete: true, facts: vec![], unparsed: vec![], secrets: vec![] };
        let (mut storage, mut ingress) = (false, false);
        let mut trouble = None;
        for (args, is_storage) in [(reach.storage_classes(), true), (reach.ingress_classes(), false)] {
            let Some(a) = run.ask(self, k8s::K8S_CLASSES, args).await else { break };
            if a.trouble.is_some() {
                trouble = trouble.or(a.trouble);
                continue;
            }
            let one = if is_storage { k8s::parse_storage_classes(&a.out.stdout, a.out.exit_code) } else { k8s::parse_ingress_classes(&a.out.stdout, a.out.exit_code) };
            *(if is_storage { &mut storage } else { &mut ingress }) = one.complete;
            parsed.facts.extend(one.facts);
            parsed.unparsed.extend(one.unparsed);
        }
        if !storage && !ingress {
            return fail(entry, trouble.as_ref().or(run.stopped.as_ref()));
        }
        parsed.complete = storage && ingress;
        self.file(run.by, cluster, &parsed, Some(0), &|k| (storage && k.starts_with("k8s.storageclass[")) || (ingress && k.starts_with("k8s.ingressclass[")), entry);
        if let (None, Some(t)) = (&entry.reason, &trouble) {
            entry.reason = Some(match t {
                Trouble::NotReadable => "not_readable: the account of this context may not read one kind of class".into(),
                t => t.message(),
            });
        }
    }

    /// K7: the Argo CD applications and Flux kustomizations that the workloads of the namespaces name as their owners.
    #[allow(clippy::too_many_arguments)]
    async fn read_gitops(&self, run: &mut Run<'_>, reach: &k8s::Reach<'_>, cluster: &Host, wanted: &[String], all: &[String], whole: bool, entry: &mut CollectorReport) {
        let owners: Vec<(String, String)> = self
            .kb
            .facts(&cluster.id)
            .into_iter()
            .filter(|f| f.key.contains(".workload[") && f.key.ends_with(".owner"))
            .filter_map(|f| match (namespace(&f.key), f.value) {
                (Some(ns), Value::Text(owner)) if wanted.iter().any(|w| w == ns) => Some((ns.to_string(), owner)),
                _ => None,
            })
            .collect();
        let (targets, left_out) = k8s::gitops_targets(&owners);
        let mut reads = Vec::new();
        let mut trouble = None;
        for target in targets {
            let object = self.read_gitops_object(run, reach, &target, &mut trouble).await;
            reads.push(k8s::GitopsRead { target, object });
        }
        let read_all = left_out == 0 && reads.iter().all(|r| r.object.is_some());
        let parsed = k8s::gitops_result(&reads, read_all, Vec::new());
        // A namespace is covered when every object that an owner of it names was read; an application that is not found keeps
        // what is known of it.
        let ok: Vec<String> = if left_out > 0 { Vec::new() } else { wanted.iter().filter(|n| reads.iter().filter(|r| r.target.used_in.contains(n)).all(|r| r.object.is_some())).cloned().collect() };
        let covers = |k: &str| namespace(k).is_some_and(|n| ok.iter().any(|r| r == n) || (!whole && !all.iter().any(|a| a == n)));
        self.file(run.by, cluster, &parsed, Some(0), &covers, entry);
        if let (None, Some(t)) = (&entry.reason, &trouble) {
            entry.reason = Some(t.message());
        }
        if left_out > 0 && entry.reason.is_none() {
            entry.reason = Some(format!("only the first {} of {} objects were read", k8s::MAX_GITOPS, k8s::MAX_GITOPS + left_out));
        }
    }

    /// One object of K7. `None`: it was not read; `trouble` keeps the first reason that is not "it is not there".
    async fn read_gitops_object(&self, run: &mut Run<'_>, reach: &k8s::Reach<'_>, t: &k8s::GitopsTarget, trouble: &mut Option<Trouble>) -> Option<k8s::GitopsObject> {
        let flux = t.tool == k8s::GitopsTool::Flux;
        let args = if flux { reach.kustomization(&t.namespace, &t.name) } else { reach.application(&t.namespace, &t.name) };
        let a = run.ask(self, k8s::K8S_GITOPS, args).await?;
        let text = match a.text() {
            Ok(text) => text,
            Err(Trouble::NotFound) => return None,
            Err(e) => {
                trouble.get_or_insert(e);
                return None;
            }
        };
        if !flux {
            return k8s::parse_application(&text, &t.name);
        }
        let mut object = k8s::parse_kustomization(&text, &t.name, &t.namespace)?;
        if let Some(args) = object.source.as_ref().and_then(|(kind, ns, name)| reach.flux_source(kind, ns, name)) {
            // A repository that cannot be read leaves the address out, not the kustomization.
            if let Some(Ok(text)) = run.ask(self, k8s::K8S_GITOPS, args).await.map(Answer::text) {
                object.repository = k8s::parse_source(&text);
            }
        }
        Some(object)
    }

    /// K8: the hosts of the ingresses and, when the cluster has the Gateway API, of the HTTP routes.
    #[allow(clippy::too_many_arguments)]
    async fn read_entries(&self, run: &mut Run<'_>, reach: &k8s::Reach<'_>, cluster: &Host, wanted: &[String], all: &[String], whole: bool, entry: &mut CollectorReport) {
        let gateway = self.kb.facts(&cluster.id).iter().any(|f| f.key == "k8s.api[gateway.networking.k8s.io].kinds" && matches!(&f.value, Value::List(l) if l.iter().any(|k| k == "httproutes")));
        let mut parsed = ParseResult { collector: k8s::K8S_ENTRY.into(), complete: true, facts: vec![], unparsed: vec![], secrets: vec![] };
        let (mut read, mut troubles) = (Vec::new(), Vec::new());
        run.allow(2 * wanted.len());
        for ns in wanted {
            let Some(ingresses) = run.ask(self, k8s::K8S_ENTRY, reach.ingresses(ns)).await else { break };
            let ingresses = Some(ingresses);
            let routes = if gateway { run.ask(self, k8s::K8S_ENTRY, reach.http_routes(ns)).await } else { None };
            let one = k8s::parse_entries(source(&ingresses), if gateway { source(&routes) } else { k8s::Source::Absent }, ns);
            if one.facts.is_empty() {
                troubles.extend(ingresses.as_ref().and_then(|a| a.trouble.clone()).into_iter().chain(routes.as_ref().and_then(|r| r.trouble.clone())));
            }
            if one.complete {
                read.push(ns.clone());
            }
            parsed.facts.extend(one.facts);
            parsed.unparsed.extend(one.unparsed);
            parsed.secrets.extend(one.secrets);
        }
        parsed.complete = read.len() == all.len();
        let covers = |k: &str| namespace(k).is_some_and(|n| read.iter().any(|r| r == n) || (!whole && !all.iter().any(|a| a == n)));
        if parsed.facts.is_empty() && read.is_empty() {
            return fail(entry, troubles.first().or(run.stopped.as_ref()));
        }
        self.file(run.by, cluster, &parsed, Some(0), &covers, entry);
        entry.complete = Some(read.len() == wanted.len());
        if read.len() < wanted.len() {
            entry.reason = Some(format!("{} of {} namespaces were read completely", read.len(), wanted.len()));
        }
    }

    /// The rights of the account as the binding holds them, and whether every list was complete. `before` keeps the parts of
    /// the namespaces this run does not read.
    async fn read_rights(&self, run: &mut Run<'_>, reach: &k8s::Reach<'_>, wanted: &[String], all: &[String], before: Option<&str>) -> Result<(String, bool), Option<Trouble>> {
        // `no` ends with exit code 1 and the word on standard output, which is no failure.
        let yes = |a: Option<Answer>| match a {
            Some(a) if matches!(a.out.stdout.trim(), "yes" | "no") => Ok(a.out.stdout.trim() == "yes"),
            a => Err(a.and_then(|a| a.trouble)),
        };
        if yes(run.ask(self, k8s::K8S_RIGHTS, reach.may_everything()).await)? {
            return Ok(("cluster-admin".into(), true));
        }
        let cluster = if yes(run.ask(self, k8s::K8S_RIGHTS, reach.may_read_everywhere()).await)? { "view" } else { "none" };
        let mut parts: Vec<String> = all.iter().filter(|n| !wanted.contains(n)).filter_map(|n| before.and_then(|b| part(b, n)).map(|r| format!("{n}: {r}"))).collect();
        let mut complete = true;
        for ns in wanted {
            let Some(a) = run.ask(self, k8s::K8S_RIGHTS, reach.rights(ns)).await else {
                complete = false;
                break;
            };
            if a.out.stdout.trim().is_empty() {
                complete = false;
                continue;
            }
            let partial = a.out.stderr.to_ascii_lowercase().contains("incomplete");
            complete &= !partial;
            parts.push(format!("{ns}: {}", k8s::summarize_rights(&a.out.stdout, partial)));
        }
        parts.sort();
        let last = format!("cluster: {cluster}");
        let more = "more: not listed";
        let mut text = String::new();
        for p in parts {
            if text.len() + p.len() + 2 + last.len() + more.len() + 2 > MAX_RIGHTS {
                text.push_str(more);
                text.push_str("; ");
                break;
            }
            text.push_str(&p);
            text.push_str("; ");
        }
        Ok((text + &last, complete))
    }

    /// Stores what a collector read, with an incident for each secret the output held.
    pub(crate) fn file(&self, by: Asker<'_>, cluster: &Host, parsed: &ParseResult, exit: Option<i32>, covered: &dyn Fn(&str) -> bool, entry: &mut CollectorReport) {
        let (conversation, call) = Self::asked_by(by);
        match self.kb.record_covering(&cluster.id, parsed, exit, None, covered) {
            Ok(RunOutcome { complete, added, superseded, unchanged, gone, secrets, unparsed, .. }) => {
                (entry.complete, entry.added, entry.superseded, entry.unchanged, entry.gone, entry.secrets) = (Some(complete), added, superseded, unchanged, gone, secrets.len());
                entry.to_confirm = parsed.facts.iter().filter(|f| f.confidence == partnerit_kb::Confidence::ToConfirm).count();
                entry.reason = unparsed.first().map(|u| u.reason.clone());
                if !secrets.is_empty() {
                    self.incidents.record_all(secrets.iter().map(|s| self.collect_incident(conversation.as_ref(), call.unwrap_or(""), None, cluster, s, &parsed.collector)).collect());
                }
            }
            Err(e) => {
                entry.status = Status::Failed;
                entry.reason = Some(format!("not recorded: {e}"));
            }
        }
    }

    fn record_cluster_collected(&self, by: Asker<'_>, cluster: &Host, c: &Named, r: &ClusterReport) {
        let (conversation, call) = Self::asked_by(by);
        let ctx = Context { user_id: self.user_id(), conversation, system_id: if let [only] = cluster.systems.as_slice() { Some(only.clone()) } else { None }, host_id: Some(cluster.id.clone()), session_key: None };
        let count = |st: Status| r.collectors.iter().filter(|c| c.status == st).count();
        let sum = |f: fn(&CollectorReport) -> usize| r.collectors.iter().map(f).sum::<usize>();
        let data = json!({
            "protocol": "k8s", "host": cluster.id, "systems": cluster.systems, "context": c.context.name, "config": c.config, "state": r.check.as_ref().map(|c| c.state), "outcome": r.outcome,
            "run": count(Status::Run), "fresh": count(Status::Fresh), "skipped": count(Status::Skipped), "failed": count(Status::Failed), "not_run": count(Status::NotRun),
            "added": sum(|c| c.added), "superseded": sum(|c| c.superseded), "gone": sum(|c| c.gone), "to_confirm": sum(|c| c.to_confirm), "secrets": sum(|c| c.secrets),
            "commands": r.commands.len(), "seconds": r.seconds, "by": by.name(), "call_id": call,
        });
        let _ = self.audit.append(&ctx, Event::Unknown { kind: "kb_collected".into(), data });
    }
}

fn source(a: &Option<Answer>) -> k8s::Source<'_> {
    match a {
        Some(a) if a.trouble.is_none() => k8s::Source::Output(&a.out.stdout, a.out.exit_code),
        _ => k8s::Source::Unread,
    }
}

fn fail(entry: &mut CollectorReport, t: Option<&Trouble>) {
    match t {
        None => entry.status = Status::NotRun,
        Some(t) => {
            entry.status = Status::Failed;
            entry.reason = Some(match t {
                Trouble::NotReadable => "not_readable: the account of this context may not read it".into(),
                t => t.message(),
            });
        }
    }
}

fn seconds(since: Instant) -> f64 {
    (since.elapsed().as_secs_f64() * 10.0).round() / 10.0
}

fn younger(at: &str, than: Duration) -> bool {
    parse_ts(at).is_some_and(|t| OffsetDateTime::now_utc() - t < than)
}

fn labels(hosts: &[Host]) -> String {
    hosts.iter().take(5).map(|h| format!("{} [{}]", host_label(h), h.id)).collect::<Vec<_>>().join(", ")
}

fn moved_text(c: &Named, stored: Option<&str>) -> String {
    format!("The context {:?} points at another server now ({}, not {})", c.context.name, c.context.server.as_deref().unwrap_or("no readable address"), stored.unwrap_or("none"))
}

/// The namespaces of one system's scope, or of every system's.
fn namespaces_of(cluster: &Host, system: Option<&str>) -> Vec<String> {
    let all: BTreeSet<String> = cluster.systems.iter().filter(|s| system.is_none_or(|w| w == s.as_str())).flat_map(|s| cluster.scope(s).namespaces).collect();
    all.into_iter().collect()
}

/// The namespace of `ns[<name>]...`; a name has no `]`.
fn namespace(key: &str) -> Option<&str> {
    key.strip_prefix("ns[")?.split(']').next()
}

/// The words for one namespace in the rights of a binding.
fn part<'a>(rights: &'a str, ns: &str) -> Option<&'a str> {
    rights.split("; ").find_map(|p| p.strip_prefix(ns)?.strip_prefix(": "))
}
