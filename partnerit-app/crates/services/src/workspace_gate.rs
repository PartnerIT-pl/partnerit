//! The workspace gate: asks the person before an agent of one workspace works on a host of another
//! ([`partnerit_tool_common::workspace::WorkspaceGate`]). It helps against mistakes; an agent with its own shell can connect
//! without it.
//!
//! An agent whose launch has no workspace passes everywhere, without a question, a lock or a wait.
//!
//! # When it asks
//!
//! 1. `stage: "address"`: before anything is sent, when the address belongs only to hosts outside the workspace
//!    (`partnerit_systems::View::outside`). Names are not resolved.
//! 2. `stage: "identity"`: after the login, when the machine is, or may be, a host outside. A machine nobody knows is
//!    recorded in the agent's workspace there, before any observer of the connect sees it.
//!
//! A web session's page has only the first: the registry has no fingerprint of a web server's certificate. A deliberate
//! difference from the design, which counts on one for HTTPS. The same for a VNC server that is reached directly. The SSH
//! host a tunnelled web session goes through (`via`) has both, like the host of an SSH session: it is recognised by its host
//! key, and by its address when there is no key to go by. Its answer comes on top of the page's: the session needs both.
//!
//! "Allow" lasts until the launch ends and covers the host records the question listed, for every protocol and account.
//! After "refuse" the agent's further calls for any of these hosts are refused without a question for [`REFUSED_FOR`], twice as
//! long after each further refusal, up to [`REFUSED_AT_MOST`]. An agent has at most [`MAX_OPEN`] questions open; a call that would
//! open another one waits for its turn.
//!
//! # Contract with the page
//!
//! The questions are in the queue of `session_request` (`handover.rs`: the event `sessions-prompts`, the commands
//! `sessions_prompts_pending` and `sessions_prompt_answer`), oldest first among the hand-overs, as [`ConnectQuestionView`].
//! Answers: `allow` and `refuse`; `grant`, or a `shareLines` above 0, is `prompt_answer_kind`. A question leaves the queue when
//! it is answered, after [`ANSWER_LIMIT`], when the window detaches, and when the last call that waits for it or the launch
//! ends. Several calls of one agent for the same hosts share one question. There is no outcome event: the person sees the
//! result in the agent's tab.
//!
//! [`ConnectQuestionView`] fields: `id`; `kind` `workspace_connect`; `stage`; `protocol` (`ssh`, `rdp`, `vnc`, `web`, `console`, or what
//! the knowledge tools name, such as `kubernetes`); `address` (`host:port`, an origin; two joined with ` + ` when a VNC screen
//! or a web page and the SSH host before it are both outside); `account` (absent when there is none); `conversation` (the full identifier);
//! `agent` (as `asker` of a hand-over); `agent_workspace` [`WorkspaceRef`] `{id, name, path}`; `hosts` [`OutsideHost`]
//! `{id, name, systems: [name], workspaces: [WorkspaceRef]}` (empty `workspaces`: in no workspace); `asked_at_ms` and
//! `expires_at_ms`. The agent gets none of these names.
//!
//! # Audit records
//!
//! - `workspace_connect_requested` {stage, protocol, address, workspace, host_workspaces, hosts}: a question, or one that
//!   nobody could be asked. The workspaces and hosts are identifiers.
//! - `workspace_connect_answered` {stage, protocol, outcome, after_s}: how it ended ([`GateOutcome`]). Also after a hand-over
//!   that gave the permission (`handed_over`). A call that ended while it waited is `conversation_ended`, like the end of its
//!   agent.
//!
//! Both name the conversation, the user and, when there is one host, the host.

use crate::handover::{AnswerError, HandOver, HandoverChoice};
use crate::operator::NO_OPERATOR_TEXT;
use crate::sessions::HolderView;
use partnerit_approvals::operator::AGENT_ADVICE;
use partnerit_audit::{Context, Event, Writer};
use partnerit_identity::ConversationId;
use partnerit_kb_tools::FarEnd;
use partnerit_systems::{AgentRegistry, Error, Evidence, Host, Observation, Recognised, Registry, View};
use partnerit_tool_common::workspace::{Address, GateFuture, GateOutcome, GateRefusal, SessionStanding, WorkspaceGate, ANSWER_LIMIT};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// The kind of the question in the queue and on the link.
pub const KIND: &str = "workspace_connect";
const REQUESTED: &str = "workspace_connect_requested";
const ANSWERED: &str = "workspace_connect_answered";
/// How often a waiting call looks whether its agent still runs.
const WATCH_EVERY: Duration = Duration::from_millis(500);

/// A workspace for the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceRef {
    pub id: String,
    pub name: String,
    /// The names from the top level down to it.
    pub path: Vec<String>,
}

/// A host outside the agent's workspace, for the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutsideHost {
    pub id: String,
    pub name: String,
    pub systems: Vec<String>,
    /// Empty: in no workspace.
    pub workspaces: Vec<WorkspaceRef>,
}

/// What a question about something else adds when its host is outside the agent's workspace: a hand-over, a new web origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutsideView {
    pub agent_workspace: WorkspaceRef,
    pub hosts: Vec<OutsideHost>,
}

/// One open question; see the module.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConnectQuestionView {
    pub id: u64,
    pub kind: &'static str,
    pub stage: &'static str,
    pub protocol: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub conversation: String,
    pub agent: HolderView,
    pub agent_workspace: WorkspaceRef,
    pub hosts: Vec<OutsideHost>,
    pub asked_at_ms: u64,
    pub expires_at_ms: u64,
    /// Milliseconds left before the gate refuses when this was sent (`expires_at_ms` less the core's clock now): the
    /// window counts down from its receipt and needs no clock of the core's.
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
}

/// What a session shows of its far end.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub standing: SessionStanding,
    pub evidence: Option<Evidence>,
    /// A second machine the session shows: the VNC server behind the tunnel's SSH host, or the page a web session is on now.
    pub also: Option<String>,
    /// The SSH host the session goes through, when `standing` and `evidence` are about what lies behind it: a tunnelled
    /// web session. (A VNC session's tunnel is its `evidence`: a VNC server has none of its own.)
    pub through: Option<Through>,
    /// The record of the cluster or the cloud account a web session goes through by a forward of the core's own, or the host the
    /// person opened a desktop from when its certificate cannot tell; `None`: neither, or the record is not known.
    pub record: Option<String>,
}

/// The SSH host of a web session's tunnel.
#[derive(Debug, Clone, Default)]
pub struct Through {
    /// `account@host:port`.
    pub address: String,
    /// Its host key; `None`: `ssh` printed none that could be read.
    pub evidence: Option<Evidence>,
    /// The machine the tunnel leads to, when it is not the SSH host itself: the page's own address may not name it.
    pub to: Option<String>,
}

/// The open sessions as the gate reads them.
pub trait SessionFacts: Send + Sync {
    fn facts(&self, protocol: &str, session: &str) -> Option<Facts>;
}

/// [`SessionFacts`] of the core's managers, held weakly: they hold the gate.
pub struct OpenSessions {
    pub ssh: Weak<partnerit_ssh::SshManager>,
    pub rdp: Weak<partnerit_rdp_tools::RdpManager>,
    pub vnc: Weak<partnerit_vnc_tools::VncManager>,
    pub web: Weak<partnerit_web_tools::WebManager>,
    pub console: Weak<partnerit_console::ConsoleManager>,
}

impl SessionFacts for OpenSessions {
    fn facts(&self, protocol: &str, session: &str) -> Option<Facts> {
        let seen = |end: Option<FarEnd>| match end {
            Some(FarEnd::Evidence { evidence, .. }) => Some(evidence),
            _ => None,
        };
        match protocol {
            "ssh" => {
                let m = self.ssh.upgrade()?;
                Some(Facts { standing: m.standing(session)?, evidence: m.evidence_for_gate(session), ..Facts::default() })
            }
            "rdp" => {
                let m = self.rdp.upgrade()?;
                let standing = m.standing(session)?;
                Some(match crate::kb_sources::rdp_end(&m, session) {
                    Some(FarEnd::Record { record, .. }) => Facts { standing, record: Some(record), ..Facts::default() },
                    end => Facts { standing, evidence: seen(end), ..Facts::default() },
                })
            }
            "vnc" => {
                let m = self.vnc.upgrade()?;
                let standing = m.standing(session)?;
                let server = m.session(session)?.tunnel_view().and_then(|t| partnerit_systems::host_part(&t.remote)).filter(|h| !partnerit_kb_tools::sources::is_loopback(h));
                // The SSH host of the tunnel: its key is there whatever machine the server behind it is on.
                let key = m.session(session)?.tunnel_view().map(|t| partnerit_kb_tools::sources::vnc_far_end(Some((&t.ssh_target, "localhost:0", &t.host_fingerprints))));
                Some(Facts { standing, evidence: seen(key), also: server, ..Facts::default() })
            }
            "web" => {
                let m = self.web.upgrade()?;
                let now = m.list().into_iter().find(|s| s.name == session).map(|s| s.origin).filter(|o| !o.is_empty());
                let tunnel = m.session(session)?.tunnel_view();
                Some(Facts { standing: m.standing(session)?, evidence: None, also: now, through: tunnel.as_ref().and_then(through), record: tunnel.and_then(|t| t.record) })
            }
            // The managers' word, and the two ways of the knowledge layer's sources. Nothing a console shows identifies its
            // device: only the address says something.
            "console" | "telnet" | "serial" => Some(Facts { standing: self.console.upgrade()?.standing(session)?, ..Facts::default() }),
            _ => None,
        }
    }
}

/// The SSH host of a web session's tunnel; `None` for the core's own forwards, whose cluster or account the gate judges by
/// its record ([`Facts::record`]).
fn through(t: &partnerit_web_tools::TunnelView) -> Option<Through> {
    if t.kind != "ssh" {
        return None;
    }
    // As for a server on the tunnel's own host: its key is there whatever machine the page behind it is on.
    let evidence = match partnerit_kb_tools::sources::vnc_far_end(Some((&t.through, "localhost:0", &t.host_fingerprints))) {
        FarEnd::Evidence { evidence, .. } => Some(evidence),
        _ => None,
    };
    let to = Some(t.remote.clone()).filter(|r| partnerit_systems::host_part(r).is_some_and(|h| !partnerit_kb_tools::sources::is_loopback(&h)));
    Some(Through { address: t.through.clone(), evidence, to })
}

/// Told when the gate recorded a machine that nobody knew.
pub type Recorded = Box<dyn Fn(&Host) + Send + Sync>;

/// What the gate asks about.
struct Wanted {
    stage: &'static str,
    protocol: String,
    address: String,
    account: Option<String>,
    hosts: Vec<Host>,
}

/// The person's refusals of one host to one agent.
struct Refusal {
    who: ConversationId,
    host: String,
    times: u32,
    until: Instant,
}

/// How long nothing is asked again after the first refusal, and after many.
const REFUSED_FOR: Duration = Duration::from_secs(60);
const REFUSED_AT_MOST: Duration = Duration::from_secs(3600);
/// The most questions one agent has open.
const MAX_OPEN: usize = 3;

struct Open {
    view: ConnectQuestionView,
    who: ConversationId,
    ids: Vec<String>,
    asked: Instant,
    /// When it ends unanswered.
    until: Instant,
    /// Every waiting call has a receiver; the last one that goes takes the question with it.
    done: watch::Sender<Option<GateOutcome>>,
}

/// The gate of one core.
pub struct WindowGate {
    /// Weak: the tools it holds hold the managers, which hold the gate.
    host: Weak<partnerit_mcp::Host>,
    systems: Option<AgentRegistry>,
    sessions: Box<dyn SessionFacts>,
    handover: Arc<HandOver>,
    audit: Arc<Writer>,
    user: Option<String>,
    recorded: Recorded,
    limit: Duration,
    open: Mutex<BTreeMap<u64, Open>>,
    refusals: Mutex<Vec<Refusal>>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Counts as one waiting call of a question while it lives.
struct Waiter<'a> {
    gate: &'a WindowGate,
    id: u64,
    answer: Option<watch::Receiver<Option<GateOutcome>>>,
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.answer = None;
        self.gate.settle_if(self.id, GateOutcome::ConversationEnded, |o| o.done.receiver_count() == 0);
    }
}

impl WindowGate {
    #[allow(clippy::too_many_arguments)]
    pub fn new(host: &Arc<partnerit_mcp::Host>, systems: Option<Arc<Registry>>, sessions: Box<dyn SessionFacts>, handover: Arc<HandOver>, audit: Arc<Writer>, user: Option<String>, recorded: Recorded) -> Arc<WindowGate> {
        Self::with_limit(host, systems, sessions, handover, audit, user, recorded, ANSWER_LIMIT)
    }

    #[allow(clippy::too_many_arguments)]
    fn with_limit(host: &Arc<partnerit_mcp::Host>, systems: Option<Arc<Registry>>, sessions: Box<dyn SessionFacts>, handover: Arc<HandOver>, audit: Arc<Writer>, user: Option<String>, recorded: Recorded, limit: Duration) -> Arc<WindowGate> {
        let gate = Arc::new(WindowGate { host: Arc::downgrade(host), systems: systems.map(AgentRegistry::new), sessions, handover, audit, user, recorded, limit, open: Mutex::default(), refusals: Mutex::default() });
        gate.handover.set_gate(Arc::downgrade(&gate));
        gate
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, Open>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The launch's workspace; `None`: it has none, and nothing here is about it.
    fn workspace(&self, who: &ConversationId) -> Option<String> {
        self.host.upgrade()?.launches().scope(who).workspace
    }

    /// The registry as the launch sees it now. `None` without a registry: nobody knows any host then.
    fn view(&self, who: &ConversationId) -> Option<View> {
        let scope = self.host.upgrade()?.launches().scope(who);
        Some(self.systems.as_ref()?.view(scope.workspace.as_deref(), &scope.granted))
    }

    fn grant(&self, who: &ConversationId, ids: &[String]) -> bool {
        self.host.upgrade().is_some_and(|h| h.launches().grant(who, ids))
    }

    fn runs(&self, who: &ConversationId) -> bool {
        self.host.upgrade().is_some_and(|h| h.launches().cli(who).is_some())
    }

    fn record(&self, who: &ConversationId, ids: &[String], kind: &str, data: Value) {
        // A machine that is no record (an unconfirmed clone, see `partnerit_systems::unconfirmed_key`) has no host identifier.
        let host_id = if let [one] = ids { Some(one.clone()).filter(|id| !id.starts_with("unconfirmed:")) } else { None };
        let ctx = Context { user_id: self.user.clone(), conversation: Some(who.clone()), host_id, ..Context::default() };
        let _ = self.audit.append(&ctx, Event::Unknown { kind: kind.into(), data });
    }

    // ---- what the person sees

    fn workspace_ref(&self, id: &str) -> WorkspaceRef {
        let tree = self.systems.as_ref().map(|s| s.person().workspace_tree()).unwrap_or_default();
        let live = tree.effective(id).unwrap_or(id);
        WorkspaceRef { id: live.to_string(), name: tree.name(live).unwrap_or_default().to_string(), path: tree.path(live).into_iter().map(str::to_string).collect() }
    }

    fn shown(&self, hosts: &[Host]) -> Vec<OutsideHost> {
        let Some(registry) = self.systems.as_ref().map(AgentRegistry::person) else { return Vec::new() };
        let of = registry.host_workspaces();
        hosts
            .iter()
            .map(|h| OutsideHost {
                id: h.id.clone(),
                name: h.shown_name().map(str::to_string).or_else(|| h.addresses.first().map(|a| a.address.clone())).unwrap_or_else(|| h.short_id()),
                systems: h.systems.iter().filter_map(|s| registry.system(s)).map(|s| s.name).collect(),
                workspaces: of.get(&h.id).into_iter().flatten().map(|w| self.workspace_ref(w)).collect(),
            })
            .collect()
    }

    fn outside_view(&self, who: &ConversationId, hosts: &[Host]) -> Option<OutsideView> {
        if hosts.is_empty() {
            return None;
        }
        Some(OutsideView { agent_workspace: self.workspace_ref(&self.workspace(who)?), hosts: self.shown(hosts) })
    }

    /// What the question about a web origin adds when the origin belongs to a host outside the agent's workspace. The
    /// person's yes to it allows the origin in that session, not the host.
    pub fn outside_of_origin(&self, who: &ConversationId, origin: &str) -> Option<OutsideView> {
        self.workspace(who)?;
        self.outside_view(who, &self.view(who)?.outside(origin))
    }

    /// What the hand-over question adds when the person's session is on a host outside the agent's workspace.
    pub fn outside_of_session(&self, who: &ConversationId, protocol: &str, session: &str, host_id: Option<&str>) -> Option<OutsideView> {
        self.workspace(who)?;
        self.outside_view(who, &self.hosts_of_person_session(who, protocol, session, host_id))
    }

    /// The identifier of a record now: one that was merged leads to the kept one, unless only an agent said that they are one.
    pub(crate) fn current_host(&self, id: &str) -> String {
        self.systems.as_ref().map_or_else(|| id.to_string(), |s| s.person().proven_id(id))
    }

    fn hosts_of_person_session(&self, who: &ConversationId, protocol: &str, session: &str, host_id: Option<&str>) -> Vec<Host> {
        let Some(view) = self.view(who) else { return Vec::new() };
        let mut hosts = self.sessions.facts(protocol, session).map(|f| self.outside_now(&view, &f)).unwrap_or_default();
        // The question names the kept host also when only an agent merged the two; the answer then allows nothing on it (`handed_over`).
        let current = host_id.map(|id| self.systems.as_ref().map_or_else(|| id.to_string(), |s| s.person().current_id(id)));
        let host_id = current.as_deref();
        // The host the person opened it from, also when the session itself shows no identity yet.
        let named = host_id.filter(|id| view.standing(id).is_none() && !hosts.iter().any(|h| h.id == *id));
        hosts.extend(named.and_then(|id| self.systems.as_ref()?.person().host(id)));
        hosts
    }

    /// The person handed a session over, which answers the agent's own request about that host: it may use the host until it
    /// ends, also after it gave the session back. Only for the hosts the question showed (`shown`, their identifiers): the
    /// session may have moved to another one since, and the person did not answer about that.
    pub fn handed_over(&self, who: &ConversationId, protocol: &str, session: &str, host_id: Option<&str>, shown: &[String], after: Duration) {
        if self.workspace(who).is_none() {
            return;
        }
        if let (Some(view), Some(facts)) = (self.view(who), self.sessions.facts(protocol, session)) {
            // The session's own recorder may be first; then the host is outside below, and granted.
            let _ = self.record_unknown(who, &view, &facts);
        }
        // Only an agent said that the record the session was opened from is that host.
        let host_id = host_id.filter(|id| !self.systems.as_ref().is_some_and(|s| s.person().merge_was_claimed(id)));
        let ids: Vec<String> = self.hosts_of_person_session(who, protocol, session, host_id).into_iter().map(|h| h.id).filter(|id| shown.contains(id)).collect();
        if !ids.is_empty() && self.grant(who, &ids) {
            self.record(who, &ids, ANSWERED, json!({"stage": "identity", "protocol": protocol, "outcome": GateOutcome::HandedOver.as_str(), "after_s": after.as_secs()}));
        }
    }

    // ---- the rules

    /// The hosts outside that a session is, or may be, on, the SSH host it goes through included.
    fn outside_now(&self, view: &View, f: &Facts) -> Vec<Host> {
        let mut hosts = Self::outside_behind(view, f);
        add_hosts(&mut hosts, f.through.iter().flat_map(|t| Self::outside_through(view, t)));
        hosts
    }

    /// Those without the SSH host of a tunnelled web session.
    fn outside_behind(view: &View, f: &Facts) -> Vec<Host> {
        let mut hosts = match f.evidence.as_ref().map(|e| view.recognise(e)) {
            Some(Ok(Recognised::Outside(hosts))) => hosts,
            Some(Ok(Recognised::Visible(_) | Recognised::Unknown)) => Vec::new(),
            Some(Ok(Recognised::Unidentified) | Err(_)) | None => view.outside(&f.standing.address),
        };
        add_hosts(&mut hosts, f.also.iter().chain(f.through.iter().filter_map(|t| t.to.as_ref())).flat_map(|a| view.outside(a)));
        hosts
    }

    /// The hosts outside that a tunnel's SSH host is, or may be, by the rules of an SSH session's host.
    fn outside_through(view: &View, t: &Through) -> Vec<Host> {
        match t.evidence.as_ref().map(|e| view.recognise(e)) {
            Some(Ok(Recognised::Outside(hosts))) => hosts,
            Some(Ok(Recognised::Visible(_) | Recognised::Unknown)) => Vec::new(),
            Some(Ok(Recognised::Unidentified) | Err(_)) | None => view.outside(&t.address),
        }
    }

    /// Records the machines that nobody knows in the agent's workspace. `Err`: somebody recorded one outside meanwhile.
    ///
    /// A machine reached at the address of a host outside that the person allowed goes into the workspace of that host, and the
    /// permission covers it. This is the usual case of a host known by SSH that is now reached by RDP or HTTPS: its record has no
    /// such certificate. In the agent's workspace the new record would make the address one of the workspace, and no later agent
    /// there would be asked about it, although the person allowed it to this one until it ends.
    fn record_unknown(&self, who: &ConversationId, view: &View, f: &Facts) -> Result<(), ()> {
        for evidence in f.evidence.iter().chain(f.through.iter().filter_map(|t| t.evidence.as_ref())) {
            if !matches!(view.recognise(evidence), Ok(Recognised::Unknown)) {
                continue;
            }
            let beside = view.allowed_at(&evidence.address).zip(self.systems.as_ref()).map(|(id, systems)| {
                let of = systems.person().host_workspaces();
                systems.view(of.get(&id).and_then(|w| w.first()).map(|w| w.as_ref()), &[])
            });
            match beside.as_ref().unwrap_or(view).observe(evidence) {
                Ok(Observation::New { host }) => {
                    if beside.is_some() {
                        self.grant(who, std::slice::from_ref(&host.id));
                    }
                    (self.recorded)(&host);
                }
                // A record that the agent's own view did not match, for example one added by hand since: it has the machine's
                // fingerprints now, so the next look finds it outside and the person is asked.
                Ok(Observation::Known { .. }) if beside.is_some() => return Err(()),
                Ok(_) => {}
                Err(Error::OutsideWorkspace) => return Err(()),
                Err(e) => eprintln!("[PartnerIT] the host of {} could not be recorded: {e}", evidence.address),
            }
        }
        Ok(())
    }

    fn may_use(&self, who: &ConversationId, protocol: &str, session: &str) -> bool {
        if self.workspace(who).is_none() {
            return true;
        }
        let Some(f) = self.sessions.facts(protocol, session) else { return false };
        if f.standing.delegate.as_ref() == Some(who) {
            return true;
        }
        if !f.standing.passed {
            return false;
        }
        // A machine that is no record is the business of the agent that connected to it.
        let own = f.standing.opener.as_ref() == Some(who);
        let Some(view) = self.view(who) else { return own };
        let by_address = |address: &str| {
            if !view.outside(address).is_empty() {
                return Some(false);
            }
            let wanted = partnerit_systems::host_part(address);
            // As in `View::outside`: a record that an agent added and no connection confirmed says only what the agent thinks
            // is there, so it makes nobody's session the business of the workspace.
            let confirmed = |h: &Host| h.added_by_agent.is_none() || !h.awaits_identity();
            let known = view.hosts().iter().any(|h| h.is_host() && confirmed(h) && h.known_addresses().any(|a| wanted.is_some() && partnerit_systems::host_part(&a.address) == wanted));
            known.then_some(true)
        };
        // Whether the machine is one of the agent's; `None`: nobody knows it.
        let known = |evidence: Option<&Evidence>, address: &str| match evidence.map(|e| view.recognise(e)) {
            Some(Ok(Recognised::Visible(_))) => Some(true),
            Some(Ok(Recognised::Outside(_))) => Some(false),
            Some(Ok(Recognised::Unknown)) => None,
            Some(Ok(Recognised::Unidentified) | Err(_)) | None => by_address(address),
        };
        if !f.through.as_ref().is_none_or(|t| known(t.evidence.as_ref(), &t.address).unwrap_or(own)) {
            return false;
        }
        // The machine a tunnel leads to, also for the agent that opened it: the person may have moved it since.
        if !f.through.iter().flat_map(|t| &t.to).all(|a| by_address(a).unwrap_or(own)) {
            return false;
        }
        // The cluster or the account a forward goes through: where the person has put its record since it opened.
        let elsewhere = |id: &String| view.standing(id).is_none() && self.systems.as_ref().is_some_and(|s| s.person().host(id).is_some());
        if f.record.as_ref().is_some_and(elsewhere) {
            return false;
        }
        let known = known(f.evidence.as_ref(), &f.standing.address);
        // The person allowed the agent's own web session the origin it is on now.
        let second = f.also.as_ref().filter(|_| !(own && protocol == "web"));
        known.unwrap_or(own) && second.is_none_or(|a| by_address(a).unwrap_or(own))
    }

    async fn check_address(&self, who: &ConversationId, to: &[Address], protocol: &str) -> Result<(), GateRefusal> {
        if self.workspace(who).is_none() {
            return Ok(());
        }
        loop {
            let Some(view) = self.view(who) else { return Ok(()) };
            let mut wanted = Wanted { stage: "address", protocol: protocol.into(), address: String::new(), account: None, hosts: Vec::new() };
            for a in to {
                let outside = view.outside(&a.target);
                if outside.is_empty() {
                    continue;
                }
                wanted.address = if wanted.address.is_empty() { a.target.clone() } else { format!("{} + {}", wanted.address, a.target) };
                wanted.account = wanted.account.or_else(|| a.account.clone());
                for h in outside {
                    if !wanted.hosts.iter().any(|x| x.id == h.id) {
                        wanted.hosts.push(h);
                    }
                }
            }
            if wanted.hosts.is_empty() {
                return Ok(());
            }
            // Allowed: looked at again, for what was recorded while the person read the question.
            self.ask(who, wanted).await?;
        }
    }

    async fn check_identity(&self, who: &ConversationId, protocol: &str, session: &str) -> Result<(), GateRefusal> {
        if self.workspace(who).is_none() {
            return Ok(());
        }
        loop {
            let Some(f) = self.sessions.facts(protocol, session) else {
                return Err(GateRefusal { outcome: GateOutcome::ConversationEnded, message: "The connection ended before its host was identified.".into() });
            };
            let Some(view) = self.view(who).filter(|_| f.standing.delegate.as_ref() != Some(who)) else { return Ok(()) };
            let hosts = self.outside_now(&view, &f);
            if hosts.is_empty() {
                if self.record_unknown(who, &view, &f).is_ok() {
                    return Ok(());
                }
                continue;
            }
            let (address, account) = Self::asked_about(&view, &f);
            self.ask(who, Wanted { stage: "identity", protocol: protocol.into(), address, account, hosts }).await?;
        }
    }

    /// What the identity question names: the session's address; for a tunnelled web session whichever of the SSH host and the
    /// page is outside, as the address question does.
    fn asked_about(view: &View, f: &Facts) -> (String, Option<String>) {
        let page = (f.standing.address.clone(), f.standing.account.clone());
        let Some(t) = f.through.as_ref().filter(|t| !Self::outside_through(view, t).is_empty()) else { return page };
        let (account, host) = t.address.split_once('@').map_or((None, t.address.as_str()), |(a, h)| (Some(a.to_string()), h));
        let behind = !Self::outside_behind(view, f).is_empty();
        (if behind { format!("{host} + {}", page.0) } else { host.to_string() }, account)
    }

    async fn check_records(&self, who: &ConversationId, protocol: &str, ids: &[String]) -> Result<(), GateRefusal> {
        if self.workspace(who).is_none() {
            return Ok(());
        }
        let (Some(view), Some(registry)) = (self.view(who), self.systems.as_ref().map(AgentRegistry::person)) else { return Ok(()) };
        let hosts: Vec<Host> = ids.iter().filter(|id| view.standing(id).is_none()).filter_map(|id| registry.host(id)).collect();
        let Some(first) = hosts.first() else { return Ok(()) };
        let address = first.addresses.first().map(|a| a.address.clone()).unwrap_or_default();
        self.ask(who, Wanted { stage: "identity", protocol: protocol.into(), address, account: None, hosts }).await
    }

    // ---- the question

    fn refusals(&self) -> MutexGuard<'_, Vec<Refusal>> {
        self.refusals.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the person refused one of these hosts to the agent a short while ago.
    fn refused_lately(&self, who: &ConversationId, ids: &[String]) -> bool {
        let now = Instant::now();
        self.refusals().iter().any(|r| r.who == *who && r.until > now && ids.contains(&r.host))
    }

    fn remember_refusal(&self, who: &ConversationId, ids: &[String]) {
        let mut all = self.refusals();
        all.retain(|r| self.runs(&r.who));
        for id in ids {
            let i = all.iter().position(|r| r.who == *who && r.host == *id).unwrap_or_else(|| {
                all.push(Refusal { who: who.clone(), host: id.clone(), times: 0, until: Instant::now() });
                all.len() - 1
            });
            let r = &mut all[i];
            r.until = Instant::now() + (REFUSED_FOR * 2u32.pow(r.times.min(10))).min(REFUSED_AT_MOST);
            r.times += 1;
        }
    }

    /// The open questions, by their number in the queue.
    pub(crate) fn questions(&self) -> Vec<ConnectQuestionView> {
        self.lock().values().map(|o| ConnectQuestionView { answer_within_ms: Some(o.view.expires_at_ms.saturating_sub(now_ms())), ..o.view.clone() }).collect()
    }

    /// The person's answer.
    pub(crate) fn answer(&self, id: u64, choice: HandoverChoice, share_lines: Option<u32>) -> Result<(), AnswerError> {
        if !self.lock().contains_key(&id) {
            return Err(AnswerError::NotFound);
        }
        let outcome = match choice {
            _ if share_lines.is_some_and(|n| n > 0) => return Err(AnswerError::WrongKind),
            HandoverChoice::Allow => GateOutcome::Allowed,
            HandoverChoice::Refuse => GateOutcome::Refused,
            HandoverChoice::Grant => return Err(AnswerError::WrongKind),
        };
        self.settle_if(id, outcome, |_| true).then_some(()).ok_or(AnswerError::NotFound)
    }

    /// The window detached and no other took its place.
    pub(crate) fn refuse_open(&self) {
        let ids: Vec<u64> = self.lock().keys().copied().collect();
        for id in ids {
            self.settle_if(id, GateOutcome::NoOperatorWindow, |_| true);
        }
    }

    /// Ends question `id`, once, whoever is first. The permission is in force before anybody can see that the question is
    /// gone, so a call that comes meanwhile does not ask again.
    fn settle_if(&self, id: u64, outcome: GateOutcome, when: impl FnOnce(&Open) -> bool) -> bool {
        let (o, outcome) = {
            let mut open = self.lock();
            if !open.get(&id).is_some_and(when) {
                return false;
            }
            let Some(o) = open.remove(&id) else { return false };
            // A launch that ended takes no permission.
            let outcome = if outcome == GateOutcome::Allowed && !self.grant(&o.who, &o.ids) { GateOutcome::ConversationEnded } else { outcome };
            (o, outcome)
        };
        self.record(&o.who, &o.ids, ANSWERED, json!({"stage": o.view.stage, "protocol": o.view.protocol, "outcome": outcome.as_str(), "after_s": o.asked.elapsed().as_secs()}));
        if outcome == GateOutcome::NoOperatorWindow {
            self.refused_step(&o.who, &o.view.address);
        }
        if outcome == GateOutcome::Refused {
            // Before anybody can see that the question is gone, as the permission above.
            self.remember_refusal(&o.who, &o.ids);
        }
        o.done.send_replace(Some(outcome));
        self.handover.emit_queue();
        true
    }

    fn refused_step(&self, who: &ConversationId, address: &str) {
        self.handover.operator().refuse(KIND, "", Some(who.as_str()), &format!("let an agent connect to {address}, a host outside its workspace"));
    }

    async fn ask(&self, who: &ConversationId, w: Wanted) -> Result<(), GateRefusal> {
        let stage = w.stage;
        let outcome = self.outcome(who, w).await;
        if outcome == GateOutcome::Allowed {
            return Ok(());
        }
        Err(GateRefusal { outcome, message: text(outcome, stage, self.limit) })
    }

    async fn outcome(&self, who: &ConversationId, w: Wanted) -> GateOutcome {
        let Some(workspace) = self.workspace(who) else { return GateOutcome::Allowed };
        if !self.runs(who) {
            return GateOutcome::ConversationEnded;
        }
        let ids: Vec<String> = w.hosts.iter().map(|h| h.id.clone()).collect();
        let hosts = self.shown(&w.hosts);
        let mut host_workspaces: Vec<&str> = hosts.iter().flat_map(|h| &h.workspaces).map(|w| w.id.as_str()).collect();
        host_workspaces.sort_unstable();
        host_workspaces.dedup();
        let requested = json!({"stage": w.stage, "protocol": w.protocol, "address": w.address, "workspace": workspace, "host_workspaces": host_workspaces, "hosts": ids});
        // Asked of nobody: the two records all the same.
        let unasked = |outcome: GateOutcome, repeated: bool| {
            self.record(who, &ids, REQUESTED, requested.clone());
            let mut data = json!({"stage": w.stage, "protocol": w.protocol, "outcome": outcome.as_str(), "after_s": 0});
            if repeated {
                data["repeated"] = json!(true);
            }
            self.record(who, &ids, ANSWERED, data);
            if outcome == GateOutcome::NoOperatorWindow {
                self.refused_step(who, &w.address);
            }
            outcome
        };
        let agent = self.handover.holder(who, None);
        let agent_workspace = self.workspace_ref(&workspace);
        // The wait for a turn is part of the call's time: the sessions are held for no longer than one question takes.
        let turn_until = Instant::now() + self.limit;
        let mut waited = false;
        let (id, rx, until, new) = loop {
            if !self.handover.operator().attached() {
                return unasked(GateOutcome::NoOperatorWindow, false);
            }
            if !self.runs(who) {
                return unasked(GateOutcome::ConversationEnded, false);
            }
            if self.refused_lately(who, &ids) {
                return unasked(GateOutcome::Refused, true);
            }
            {
                let mut open = self.lock();
                // Answered between the caller's look and now.
                if self.view(who).is_some_and(|v| ids.iter().all(|id| v.standing(id).is_some())) {
                    return GateOutcome::Allowed;
                }
                // Two calls for one host: one question, and both get its answer.
                if let Some((id, o)) = open.iter().find(|(_, o)| o.who == *who && ids.iter().all(|id| o.ids.contains(id))) {
                    break (*id, o.done.subscribe(), o.until, false);
                }
                if open.values().filter(|o| o.who == *who).count() < MAX_OPEN {
                    let id = self.handover.next_id();
                    let (done, rx) = watch::channel(None);
                    let (asked, asked_at_ms) = (Instant::now(), now_ms());
                    let until = if waited { turn_until } else { asked + self.limit };
                    let view = ConnectQuestionView {
                        id,
                        kind: KIND,
                        stage: w.stage,
                        protocol: w.protocol,
                        address: w.address,
                        account: w.account,
                        conversation: who.as_str().to_string(),
                        agent,
                        agent_workspace,
                        hosts,
                        asked_at_ms,
                        expires_at_ms: asked_at_ms + until.saturating_duration_since(asked).as_millis() as u64,
                        answer_within_ms: None,
                    };
                    self.record(who, &ids, REQUESTED, requested);
                    open.insert(id, Open { view, who: who.clone(), ids, asked, until, done });
                    break (id, rx, until, true);
                }
            }
            if Instant::now() >= turn_until {
                return unasked(GateOutcome::TimedOut, false);
            }
            waited = true;
            tokio::time::sleep(WATCH_EVERY.min(self.limit / 4)).await;
        };
        if new {
            self.handover.emit_queue();
        }
        let mut waiter = Waiter { gate: self, id, answer: Some(rx) };
        let deadline = tokio::time::Instant::from_std(until);
        let answer = waiter.answer.as_mut().expect("set above");
        loop {
            if let Some(outcome) = *answer.borrow() {
                return outcome;
            }
            // Also a window that detached between the look above and the question.
            if !self.handover.operator().attached() {
                self.settle_if(id, GateOutcome::NoOperatorWindow, |_| true);
                continue;
            }
            if !self.runs(who) {
                self.settle_if(id, GateOutcome::ConversationEnded, |_| true);
                continue;
            }
            tokio::select! {
                _ = answer.changed() => {}
                _ = tokio::time::sleep_until(deadline) => {
                    self.settle_if(id, GateOutcome::TimedOut, |_| true);
                }
                _ = tokio::time::sleep(WATCH_EVERY) => {}
            }
        }
    }
}

fn add_hosts(hosts: &mut Vec<Host>, more: impl Iterator<Item = Host>) {
    for h in more {
        if !hosts.iter().any(|x| x.id == h.id) {
            hosts.push(h);
        }
    }
}

/// What the agent reads. It names no host, system or workspace.
fn text(outcome: GateOutcome, stage: &str, limit: Duration) -> String {
    let (what, done) = if stage == "address" {
        ("This address belongs to a host outside your workspace, and the person keeps the hosts of each workspace apart, so an agent reaches another workspace's host only with the person's permission", "Nothing was connected.")
    } else {
        ("What you reached is outside your workspace, and the person keeps each workspace's hosts apart, so it may be used only with the person's permission", "You cannot use it, and a connection you opened to it was closed.")
    };
    match outcome {
        GateOutcome::TimedOut => format!("{what}. The person did not answer within {} s. {done} Try again when the person is back; do not ask in a loop.", limit.as_secs()),
        GateOutcome::NoOperatorWindow => format!("{what}, so the person has to allow it. {NO_OPERATOR_TEXT}. {done} {AGENT_ADVICE}"),
        GateOutcome::ConversationEnded => format!("{what}. The question to the person was closed before an answer. {done}"),
        _ => format!("{what}. The person refused to let you use it. {done} Do not ask again and do not look for another way to it; continue without it, or tell the person what you need."),
    }
}

impl WorkspaceGate for WindowGate {
    fn scoped(&self, who: &ConversationId) -> bool {
        self.workspace(who).is_some()
    }

    fn before_connect(&self, who: &ConversationId, to: &[Address], protocol: &str) -> GateFuture<'_> {
        let (who, to, protocol) = (who.clone(), to.to_vec(), protocol.to_string());
        Box::pin(async move { self.check_address(&who, &to, &protocol).await })
    }

    fn identified(&self, who: &ConversationId, protocol: &str, session: &str) -> GateFuture<'_> {
        let (who, protocol, session) = (who.clone(), protocol.to_string(), session.to_string());
        Box::pin(async move { self.check_identity(&who, &protocol, &session).await })
    }

    fn usable(&self, who: &ConversationId, protocol: &str, session: &str) -> bool {
        self.may_use(who, protocol, session)
    }

    fn records(&self, who: &ConversationId, protocol: &str, records: &[String]) -> GateFuture<'_> {
        let (who, protocol, records) = (who.clone(), protocol.to_string(), records.to_vec());
        Box::pin(async move { self.check_records(&who, &protocol, &records).await })
    }
}

#[cfg(test)]
#[path = "workspace_gate_tests.rs"]
mod tests;
