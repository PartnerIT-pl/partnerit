//! The knowledge layer: what the collection, the connect hook and the tools share. It finds the session a call means
//! among the SSH sessions and those of the attached sources (RDP, VNC, web: [`crate::sources`]) and the registry's host
//! of that session, builds the catalogue of names, keeps the knowledge base's placement of a host in step with the
//! registry, reads the open issues of a system without writing, and says how old the facts are.

use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use partnerit_audit::Writer;
use partnerit_beads::{Beads, Filter, Target as BeadsTarget};
use partnerit_kb::{Catalog, Kb, Target};
use partnerit_secrets::IncidentSink;
use partnerit_ssh::SshManager;
use partnerit_systems::{AgentRegistry, CoreRef, Error as RegistryError, Host, Observation, Reach, System, View};
use partnerit_tool_common::workspace::WorkspaceGate;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::settings::Settings;
use crate::sources::{FarEnd, SessionSource};

/// Tuning of the layer. The defaults are the plan's.
#[derive(Debug, Clone)]
pub struct Options {
    /// A collector whose last complete run is newer than this is not run again without `refresh`, and a host whose
    /// newest run is older gets the instruction to collect after a connect. Default 24 h.
    pub freshness: Duration,
    /// Time budget of one collection, checked between commands (a running command is never cut). Default 60 s.
    pub budget: Duration,
    /// Bound of the digest after a connect. Default 2 KiB.
    pub digest_bytes: usize,
    /// Open issues listed by title. Default 5.
    pub issues_shown: usize,
    /// Longest wait for the issue database. Default 10 s.
    pub issues_wait: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            freshness: Duration::from_secs(24 * 3600),
            budget: Duration::from_secs(60),
            digest_bytes: partnerit_kb::tools::DEFAULT_DIGEST_BYTES,
            issues_shown: 5,
            issues_wait: Duration::from_secs(10),
        }
    }
}

/// The knowledge base at work for the agents: see the crate documentation.
pub struct KnowledgeLayer {
    pub(crate) kb: Arc<Kb>,
    /// Weak: the SSH manager holds this layer as its connect hook.
    pub(crate) ssh: Weak<SshManager>,
    /// What an agent reads, it reads through a view of this (see [`crate::reader`]).
    pub(crate) systems: AgentRegistry,
    pub(crate) beads: Option<Beads>,
    pub(crate) audit: Arc<Writer>,
    pub(crate) incidents: Arc<dyn IncidentSink>,
    pub(crate) settings: Settings,
    pub(crate) options: Options,
    /// Told of a host this layer recorded for the first time (see [`KnowledgeLayer::on_new_host`]).
    pub(crate) new_host: Mutex<Option<NewHostCallback>>,
    /// Told of a system an agent created (see [`KnowledgeLayer::on_new_system`]).
    pub(crate) new_system: Mutex<Option<NewSystemCallback>>,
    /// Told of two records this layer joined (see [`KnowledgeLayer::on_hosts_joined`]).
    pub(crate) hosts_joined: Mutex<Option<crate::merge_hosts::HostsJoinedCallback>>,
    /// The sessions of the other protocols (see [`KnowledgeLayer::add_session_source`]).
    pub(crate) sources: Mutex<Vec<Arc<dyn SessionSource>>>,
    /// This core ([`KnowledgeLayer::set_core`]): the core whose sessions this layer resolves to hosts.
    pub(crate) core: OnceLock<CoreRef>,
    /// The Kubernetes contexts of this core (see [`crate::kube`]).
    pub(crate) kube: crate::kube::KubeState,
    /// The AWS profiles of this core (see [`crate::aws`]).
    pub(crate) aws: crate::aws::AwsState,
    /// The Azure subscriptions of this core (see [`crate::azure`]).
    pub(crate) azure: crate::azure::AzureState,
    /// The Google Cloud projects of this core (see [`crate::gcp`]).
    pub(crate) gcp: crate::gcp::GcpState,
    /// The report of the last collection of each cluster and account since this core started (`person.rs`).
    pub(crate) last_collections: Mutex<std::collections::HashMap<String, KeptCollection>>,
    /// The pages each open web session was seen on when its connection was recorded, by the session's audit key (`connection.rs`).
    pub(crate) pages: Mutex<std::collections::HashMap<String, std::collections::BTreeSet<String>>>,
    /// Asks the person before an agent uses a record of another workspace ([`KnowledgeLayer::set_workspace_gate`]).
    pub(crate) gate: OnceLock<Arc<dyn WorkspaceGate>>,
    /// The scope of a launch by its conversation ([`KnowledgeLayer::set_launch_scopes`]).
    pub(crate) scopes: OnceLock<crate::reader::LaunchScopes>,
}

/// The report of a collection, kept for the window's view of the record.
#[derive(Clone)]
pub(crate) struct KeptCollection {
    pub at: String,
    pub by: &'static str,
    pub report: Value,
}

/// A session a tool call means: its protocol and name, and the source that has it (`None` for SSH).
#[derive(Clone)]
pub(crate) struct SessionRef {
    pub protocol: &'static str,
    pub name: String,
    pub source: Option<Arc<dyn SessionSource>>,
}

/// What the layer calls when its connect recorded a host the registry did not know.
pub type NewHostCallback = Arc<dyn Fn(Host) + Send + Sync>;

/// What the layer calls when an agent created a system.
pub type NewSystemCallback = Arc<dyn Fn(System) + Send + Sync>;

/// The registry's host of a session, or why there is none.
pub(crate) enum HostOf {
    Known(Host),
    Refused { status: &'static str, message: String },
}

/// The answer about a session whose host belongs to another workspace. It does not say which.
fn outside_host(session: &str) -> HostOf {
    HostOf::Refused {
        status: crate::reader::OUTSIDE,
        message: format!("The machine of {session} is a host outside your workspace, which the person has not allowed for this conversation. Nothing is read from or written to the knowledge base for it."),
    }
}

/// The most cores listed for one host in a result.
pub(crate) const REACH_SHOWN: usize = 10;

/// How many of a host's systems get their whole digest in one result (see [`KnowledgeLayer::system_entries`]).
pub(crate) const FULL_DIGESTS: usize = 3;

/// A registry name before it goes into a text for a model: a secret is replaced by its marker.
pub(crate) fn clean(s: &str) -> String {
    if partnerit_secrets::scan(s).is_empty() {
        s.to_string()
    } else {
        partnerit_secrets::redact(s).text
    }
}

/// How far the clocks of two computers may differ before a time in the future counts as wrong; the server allows the same.
const CLOCK_DIFFERENCE: Duration = Duration::from_secs(15 * 60);

/// Whether what was read at `at` is younger than `than`. A time further in the future is not: the clock was wrong then, and
/// the reading would count as fresh until the time has passed.
pub(crate) fn younger(at: &str, than: Duration) -> bool {
    younger_at(OffsetDateTime::now_utc(), at, than)
}

fn younger_at(now: OffsetDateTime, at: &str, than: Duration) -> bool {
    parse_ts(at).is_some_and(|t| now - t < than && t - now <= CLOCK_DIFFERENCE)
}

/// Parses the knowledge base's timestamps (`YYYY-MM-DDTHH:MM:SS.mmmZ`, UTC).
pub(crate) fn parse_ts(s: &str) -> Option<OffsetDateTime> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<u32>().ok());
    let month = time::Month::try_from(n(5..7)? as u8).ok()?;
    let date = time::Date::from_calendar_date(n(0..4)? as i32, month, n(8..10)? as u8).ok()?;
    let millis = if b.len() >= 23 && b[19] == b'.' { n(20..23)? as u16 } else { 0 };
    let t = time::Time::from_hms_milli(n(11..13)? as u8, n(14..16)? as u8, n(17..19)? as u8, millis).ok()?;
    Some(time::PrimitiveDateTime::new(date, t).assume_utc())
}

/// Whole days and hours, for an agent.
pub(crate) fn age_text(d: Duration) -> String {
    let h = d.as_secs() / 3600;
    match h {
        0 => format!("{} minute(s)", d.as_secs() / 60),
        1..=47 => format!("{h} hour(s)"),
        _ => format!("{} day(s)", h / 24),
    }
}

fn list_or_none(v: Vec<String>) -> String {
    if v.is_empty() {
        "none".to_string()
    } else {
        v.join(", ")
    }
}

pub(crate) fn host_label(h: &Host) -> String {
    // The machine's own name stays visible beside the one a person gave: it is what the host reports.
    match (&h.given_name, &h.machine_name) {
        (Some(g), Some(n)) => format!("{} ({}, {})", clean(g), clean(n), h.short_id()),
        (Some(n), None) | (None, Some(n)) => format!("{} ({})", clean(n), h.short_id()),
        (None, None) => h.short_id(),
    }
}

impl KnowledgeLayer {
    pub fn kb(&self) -> &Arc<Kb> {
        &self.kb
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn options(&self) -> &Options {
        &self.options
    }

    /// Sets the function called once for each host this layer records for the first time. The `knowledge` field of
    /// `tmux_ssh_connect` is built while the connect runs, so the layer is always the first to observe a new host:
    /// whoever else observes the same connect afterwards sees it as known. The registry answers `New` exactly once
    /// per host, so the function is called exactly once; it must not block. It replaces a function set earlier.
    /// A host an agent adds without a connection ([`crate::add`]) is told twice: when it is added
    /// (`Host::not_connected_yet`) and at the first connection, which is when its machine is known.
    pub fn on_new_host(&self, f: NewHostCallback) {
        *self.new_host.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
    }

    /// Sets the gate that a tool asks before it uses a cluster, an account or a session of another workspace. Once; without it
    /// an agent in a workspace is refused all of them.
    pub fn set_workspace_gate(&self, gate: Arc<dyn WorkspaceGate>) -> bool {
        self.gate.set(gate).is_ok()
    }

    /// Sets the function called once for each system an agent creates; it must not block. It replaces one set earlier.
    pub fn on_new_system(&self, f: NewSystemCallback) {
        *self.new_system.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
    }

    /// Names the core this layer works for. From then on every session of the core that is resolved to a host of the
    /// registry records the core in that host's `reachable_from`, and the tools tell which listed core is this one.
    /// Set once; a second call is ignored.
    pub fn set_core(&self, core: CoreRef) {
        let _ = self.core.set(core);
    }

    /// [`KnowledgeLayer::reached`] for a host already known by its id.
    pub(crate) fn reached_host(&self, host: Host, view: &View) -> HostOf {
        self.reached(HostOf::Known(host), view)
    }

    /// Records that this core reached the host, when the core is named and the host is the registry's.
    fn reached(&self, host: HostOf, view: &View) -> HostOf {
        let (HostOf::Known(h), Some(core)) = (&host, self.core.get()) else { return host };
        // person(): the application notes that this core reached the host; what is returned comes from the view.
        match self.systems.person().record_reach(&h.id, core) {
            // The host as the registry holds it now, with this core in `reachable_from`.
            Ok(_) => HostOf::Known(view.host(&h.id).unwrap_or_else(|| h.clone())),
            Err(e) => {
                eprintln!("[PartnerIT] the core could not be recorded for host {}: {e}", h.short_id());
                host
            }
        }
    }

    /// The cores a host is reached from, for an agent: the entries of `Host::reachable_from`, this core first and then
    /// the newest connection first (at most [`REACH_SHOWN`]), and what to do with them.
    pub(crate) fn reachable_from(&self, host: &Host) -> (Value, String) {
        let me = self.core.get().map(|c| c.instance.as_str());
        let mut list: Vec<&Reach> = host.reachable_from.iter().collect();
        list.sort_by(|a, b| (Some(b.instance.as_str()) == me).cmp(&(Some(a.instance.as_str()) == me)).then_with(|| b.last_connected.cmp(&a.last_connected)));
        let this_listed = list.first().is_some_and(|r| Some(r.instance.as_str()) == me);
        let entries: Vec<Value> = list
            .iter()
            .take(REACH_SHOWN)
            .map(|r| {
                let (core_host, account) = (clean(&r.host), clean(&r.account));
                json!({"name": format!("{account}@{core_host}"), "instance": r.instance, "host": core_host, "account": account, "last_connected": r.last_connected, "this_core": Some(r.instance.as_str()) == me})
            })
            .collect();
        // A cluster or an account is reached with the CLI's own context or profile, not by a session: nothing to connect.
        let advice = if !host.is_host() {
            let what = host.kind.label();
            if this_listed {
                format!("This core has reached this {what} with a context or profile of its own.")
            } else if list.is_empty() {
                format!("No core is known to have reached this {what} yet.")
            } else {
                format!("Only the cores listed have reached this {what}: tell the person which of them to use (by its name).")
            }
        } else if this_listed {
            "This core has connected to this host: connect from this core.".to_string()
        } else if list.is_empty() {
            "No core is known to have connected to this host yet. Try to connect from this core; when that does not work, tell the person which core should be used.".to_string()
        } else {
            "This core has not connected to this host, only the cores listed have. Do not try to connect from this core: tell the person which of the listed cores to use (by its name).".to_string()
        };
        (Value::Array(entries), advice)
    }

    /// Adds `reachable_from` and `reachable_from_advice` for `host` to a result object.
    pub(crate) fn add_reach(&self, v: &mut Value, host: &Host) {
        let (list, advice) = self.reachable_from(host);
        v["reachable_from"] = list;
        v["reachable_from_advice"] = json!(advice);
    }

    pub(crate) fn ssh(&self) -> Option<Arc<SshManager>> {
        self.ssh.upgrade()
    }

    /// Attaches the sessions of another protocol (RDP, VNC, web): the tools then find the host of such a session as
    /// they do for SSH, and `kb_collect` runs the Windows collectors through a source that runs PowerShell. A second
    /// source of the same protocol replaces the first.
    pub fn add_session_source(&self, source: Arc<dyn SessionSource>) {
        let mut list = self.sources.lock().unwrap_or_else(|p| p.into_inner());
        list.retain(|s| s.protocol() != source.protocol());
        list.push(source);
    }

    pub(crate) fn sources(&self) -> Vec<Arc<dyn SessionSource>> {
        self.sources.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The far end of a session of an attached source (`rdp`, `vnc`, `web`), for the window; `None` when there is none.
    pub fn far_end(&self, protocol: &str, session: &str) -> Option<FarEnd> {
        self.sources().iter().find(|s| s.protocol() == protocol)?.far_end(session)
    }

    /// Every open session that the agent may work in, as `name (protocol)`, for a message.
    pub(crate) fn session_names(&self, who: &partnerit_identity::ConversationId, view: &View) -> Vec<String> {
        let mut out: Vec<String> = self.ssh().map(|m| m.list().into_iter().filter(|s| self.may_use_session(who, view, "ssh", &s.name)).map(|s| format!("{} (ssh)", s.name)).collect()).unwrap_or_default();
        for src in self.sources() {
            out.extend(src.sessions().into_iter().filter(|n| self.may_use_session(who, view, src.protocol(), n)).map(|n| format!("{n} ({})", src.protocol())));
        }
        out
    }

    /// The session a call means. A `name` is looked up among the SSH sessions and those of every source (`protocol`
    /// narrows it; a name two protocols share needs it). Without a name: the SSH layer's choice (the session this
    /// conversation holds, or the only one), else the one session of another protocol this conversation holds, else
    /// the only session of the named `protocol`. Errors are `(code, message)`. A session with a host of another workspace that
    /// the agent may not use does not exist for it.
    pub(crate) fn find_session(&self, who: &partnerit_identity::ConversationId, view: &View, name: Option<&str>, protocol: Option<&str>) -> Result<SessionRef, (&'static str, String)> {
        let found = self.find_session_any(who, view, name, protocol)?;
        self.refuse_person_session(who, &found)?;
        Ok(found)
    }

    /// A session in the person's custody is not read for a conversation the person has not handed it to (design
    /// job-w646.1, 7.1; job-w646.16): its far end (certificate, server name, host key) tells what the person is working
    /// on, and the tools that read the host would record it. The agent asks with `session_request`.
    fn refuse_person_session(&self, who: &partnerit_identity::ConversationId, s: &SessionRef) -> Result<(), (&'static str, String)> {
        let delegate = match &s.source {
            None => match self.ssh().and_then(|m| m.list().into_iter().find(|i| i.name == s.name)).and_then(|i| i.person) {
                Some(p) => p.delegate,
                None => return Ok(()),
            },
            Some(src) => match src.person_custody(&s.name) {
                Some(d) => d,
                None => return Ok(()),
            },
        };
        if delegate.as_ref() == Some(who) {
            return Ok(());
        }
        let n = clean(&s.name);
        Err((
            "person_session_open",
            format!(
                "Session '{n}' ({}) is the person's own session{}. NOTHING of it was read and nothing was recorded. Do not look for another way into this host. If you need this session, ask the person once with session_request (protocol \"{}\", session \"{n}\", and your purpose) and accept a refusal; do not ask again in a loop.",
                s.protocol,
                if delegate.is_some() { ", handed to another agent conversation" } else { "" },
                s.protocol
            ),
        ))
    }

    /// Whether `name`, which [`Self::find_session`] did not find, may be recorded as a session that ended: no open session of any
    /// protocol has it, also none that this agent may not use. `Err`: why not, without saying that a session of another
    /// workspace exists (job-n6dy).
    pub(crate) fn name_is_of_no_open_session(&self, who: &partnerit_identity::ConversationId, view: &View, name: &str) -> Result<(), (&'static str, String)> {
        let mut open: Vec<SessionRef> = Vec::new();
        if self.ssh().is_some_and(|m| m.list().iter().any(|s| s.name == name)) {
            open.push(SessionRef { protocol: "ssh", name: name.to_string(), source: None });
        }
        open.extend(self.sources().into_iter().filter(|s| s.sessions().iter().any(|n| n == name)).map(|s| SessionRef { protocol: s.protocol(), name: name.to_string(), source: Some(s) }));
        if open.is_empty() {
            return Ok(());
        }
        for s in &open {
            self.refuse_person_session(who, s)?;
        }
        let n = clean(&name.chars().take(80).collect::<String>());
        let usable: Vec<&str> = open.iter().map(|s| s.protocol).filter(|p| self.may_use_session(who, view, p, name)).collect();
        Err((
            "unknown_session",
            if usable.is_empty() { format!("The session {n:?} cannot be named as the source.") } else { format!("The session {n:?} is open, and it is a session of protocol {}, not of the one you gave.", usable.join(", ")) },
        ))
    }

    fn find_session_any(&self, who: &partnerit_identity::ConversationId, view: &View, name: Option<&str>, protocol: Option<&str>) -> Result<SessionRef, (&'static str, String)> {
        let protocol = protocol.map(str::trim).filter(|p| !p.is_empty()).map(str::to_ascii_lowercase);
        let known: Vec<&str> = std::iter::once("ssh").chain(self.sources().iter().map(|s| s.protocol())).collect::<Vec<_>>();
        if let Some(p) = &protocol {
            if !known.contains(&p.as_str()) {
                return Err(("usage", format!("`protocol` must be one of {} (the protocols with sessions here)", known.join(", "))));
            }
        }
        let wants = |p: &str| protocol.as_deref().is_none_or(|x| x == p);
        let usable = |protocol: &str, n: &str| self.may_use_session(who, view, protocol, n);
        let ssh = self.ssh();
        let sources = self.sources();
        if let Some(n) = name {
            let mut found: Vec<SessionRef> = Vec::new();
            if wants("ssh") && ssh.as_ref().is_some_and(|m| m.list().iter().any(|s| s.name == n)) && usable("ssh", n) {
                found.push(SessionRef { protocol: "ssh", name: n.to_string(), source: None });
            }
            for src in sources.iter().filter(|s| wants(s.protocol())) {
                if src.sessions().iter().any(|s| s == n) && usable(src.protocol(), n) {
                    found.push(SessionRef { protocol: src.protocol(), name: n.to_string(), source: Some(src.clone()) });
                }
            }
            return match found.len() {
                1 => Ok(found.remove(0)),
                0 => Err(("unknown_session", format!("There is no session {:?}{}. Open sessions: {}.", clean(&n.chars().take(80).collect::<String>()), protocol.as_deref().map(|p| format!(" of protocol {p}")).unwrap_or_default(), list_or_none(self.session_names(who, view))))),
                _ => Err((
                    "session_ambiguous",
                    format!("Sessions of several protocols are named {:?} ({}); repeat the call with `protocol` set to one of them.", clean(n), found.iter().map(|f| f.protocol).collect::<Vec<_>>().join(", ")),
                )),
            };
        }
        if wants("ssh") {
            if let Some(m) = &ssh {
                if let Some(n) = m.session_name(who, None).ok().filter(|n| usable("ssh", n)) {
                    return Ok(SessionRef { protocol: "ssh", name: n, source: None });
                }
            }
        }
        let mut held: Vec<SessionRef> = Vec::new();
        for src in sources.iter().filter(|s| wants(s.protocol())) {
            held.extend(src.held_by(who).into_iter().filter(|n| usable(src.protocol(), n)).map(|n| SessionRef { protocol: src.protocol(), name: n, source: Some(src.clone()) }));
        }
        if held.len() == 1 {
            return Ok(held.remove(0));
        }
        if let Some(p) = &protocol {
            if let Some(src) = sources.iter().find(|s| s.protocol() == p) {
                let all: Vec<String> = src.sessions().into_iter().filter(|n| usable(src.protocol(), n)).collect();
                if let [only] = all.as_slice() {
                    return Ok(SessionRef { protocol: src.protocol(), name: only.clone(), source: Some(src.clone()) });
                }
            }
        }
        Err(("unknown_target", format!("No target was given and no session can be chosen. Open sessions: {}.", list_or_none(self.session_names(who, view)))))
    }

    /// The registry's host of a session of any protocol (see [`crate::sources`] for the rules of RDP, VNC and web).
    pub(crate) fn host_of(&self, s: &SessionRef, view: &View) -> HostOf {
        self.reached(self.resolve_host_of(s, view), view)
    }

    fn resolve_host_of(&self, s: &SessionRef, view: &View) -> HostOf {
        let Some(src) = &s.source else { return self.resolve_ssh_host(&s.name, view) };
        let session = &s.name;
        match src.far_end(session) {
            None => HostOf::Refused { status: "unknown_session", message: format!("The {} session '{session}' is no longer open.", s.protocol) },
            Some(FarEnd::Unknown { reason }) => HostOf::Refused {
                status: "host_not_identified",
                message: format!(
                    "The host of the {} session '{session}' cannot be identified: {reason}. Nothing is read from or written to the knowledge base for the session; when the user tells you which host of the registry it is, name it with `host`.",
                    s.protocol
                ),
            },
            Some(FarEnd::Evidence { evidence, what }) => {
                // Without a machine name the registry would take the oldest of several hosts sharing the fingerprint
                // (clones); the person decides instead, as for an ambiguous SSH host.
                if evidence.machine_name.is_none() {
                    let sharing: Vec<Host> = view.hosts().into_iter().filter(|h| h.is_host() && h.fingerprints.iter().any(|f| evidence.fingerprints.iter().any(|e| e.kind == f.kind && e.value == f.value))).collect();
                    if sharing.len() > 1 {
                        return HostOf::Refused {
                            status: "host_ambiguous",
                            message: format!(
                                "The host of the {} session '{session}' is identified by {what}, which {} known hosts share (clones): {}. Ask the user which one it is and name it with `host`; until then nothing is read from or written to the knowledge base for the session.",
                                s.protocol,
                                sharing.len(),
                                sharing.iter().map(|h| format!("{} [{}]", host_label(h), h.id)).collect::<Vec<_>>().join(", ")
                            ),
                        };
                    }
                }
                self.observe(&evidence, &format!("the {} session '{session}' ({what})", s.protocol), view)
            }
            // The cluster of a web session forwarded by the core (job-kps7): the record the core's own context reaches.
            Some(FarEnd::Record { record, what }) => match view.host(&record) {
                Some(h) => HostOf::Known(h),
                // person(): only whether the record is gone by a merge; the answer names no host.
                None if self.systems.person().merge_was_claimed(&record) => HostOf::Refused {
                    status: "host_not_identified",
                    message: format!(
                        "The {} session '{session}' was opened from a host record that was merged into another one on an agent's word alone, so the session is not taken for the kept host. Nothing is read from or written to the knowledge base for it. The user can open a session from the kept host; what you know of that host is read and written with `host`.",
                        s.protocol
                    ),
                },
                None => HostOf::Refused {
                    status: crate::reader::OUTSIDE,
                    message: format!("The {} session '{session}' reaches {what}, which is outside your workspace. Nothing is read from or written to the knowledge base for it.", s.protocol),
                },
            },
            Some(FarEnd::Address { host, what }) => {
                let matched: Vec<Host> = view
                    .hosts()
                    .into_iter()
                    // A cluster is never the far end of a session: its record holds the address of its API server.
                    .filter(|h| h.is_host() && h.known_addresses().any(|a| crate::sources::host_part(&a.address).as_deref() == Some(host.as_str())))
                    .collect();
                match matched.as_slice() {
                    [] if !view.outside(&host).is_empty() => outside_host(&format!("the {} session '{session}'", s.protocol)),
                    [one] => HostOf::Known(one.clone()),
                    [] => HostOf::Refused {
                        status: "host_not_identified",
                        message: format!(
                            "The host of the {} session '{session}' is known only by {what}, and no host of the registry was reached at {host:?}. Nothing is read from or written to the knowledge base for the session. When you know which host of the registry serves it, name it with `host`; a host that is missing there is added with kb_add_host; otherwise ask the user.",
                            s.protocol
                        ),
                    },
                    many => HostOf::Refused {
                        status: "host_ambiguous",
                        message: format!(
                            "The host of the {} session '{session}' is known only by {what}, and {} hosts of the registry were reached at {host:?}: {}. Name the one that serves it with `host` when what you saw tells them apart; otherwise ask the user which one it is.",
                            s.protocol,
                            many.len(),
                            many.iter().map(|h| format!("{} [{}]", host_label(h), h.id)).collect::<Vec<_>>().join(", ")
                        ),
                    },
                }
            }
        }
    }

    /// The fixed audit key of a session of any protocol.
    pub(crate) fn session_key_of(&self, s: &SessionRef) -> Option<String> {
        match &s.source {
            None => self.ssh().and_then(|m| m.session_key(&s.name)),
            Some(src) => src.session_key(&s.name),
        }
    }

    /// The registry's host of a logged-in SSH session. Observing a known host again changes nothing; a new one is
    /// recorded (as the window does after every connect). Facts are filed only for a host the registry is sure of.
    pub(crate) fn host_of_session(&self, session: &str, view: &View) -> HostOf {
        self.reached(self.resolve_ssh_host(session, view), view)
    }

    fn resolve_ssh_host(&self, session: &str, view: &View) -> HostOf {
        let Some(ssh) = self.ssh() else {
            return HostOf::Refused { status: "no_ssh", message: "The SSH layer is not available.".into() };
        };
        let Some(evidence) = ssh.host_evidence(session) else {
            return HostOf::Refused {
                status: "not_logged_in",
                message: format!("Session '{session}' has not finished its login, so its host is not known yet. Check it with tmux_ssh_status."),
            };
        };
        self.observe(&evidence, &format!("session '{session}'"), view)
    }

    /// Matches a session's evidence against the registry with the SSH rules. `what` names the session for a message. A new host
    /// starts in the workspace of the view.
    fn observe(&self, evidence: &partnerit_systems::Evidence, what: &str, view: &View) -> HostOf {
        let session = what;
        let observed = view.observe(evidence);
        if let Some(host) = observed.as_ref().ok().and_then(Observation::first_connection) {
            // The record an agent added is now a machine: announced as a new host is, so the window can ask the server.
            self.write_documents(host);
            self.announce_host(host);
        }
        match observed {
            Ok(Observation::New { host }) => {
                self.announce_host(&host);
                HostOf::Known(host)
            }
            Ok(Observation::Known { host, name_changed: None, .. }) => HostOf::Known(self.join_added(host, evidence, view)),
            Ok(Observation::Known { host, name_changed: Some(_), .. }) => HostOf::Refused {
                status: "machine_name_changed",
                message: format!(
                    "The host of {session} has the key or certificate of the known host {} but reports another machine name. Until the user confirms in the application that it is the same machine, nothing is read from or written to the knowledge base for it.",
                    host.short_id()
                ),
            },
            Ok(Observation::KeyChanged { host }) => HostOf::Refused {
                status: "host_key_changed",
                message: format!(
                    "The host of {session} has the address and name of the known host {} but a different host key or certificate (a reinstalled server, or another machine). The user decides in the application; until then nothing is read from or written to the knowledge base for it.",
                    host.short_id()
                ),
            },
            Ok(Observation::Ambiguous { hosts }) => HostOf::Refused {
                status: "host_ambiguous",
                message: format!(
                    "The host of {session} matches {} known hosts equally well (clones with the same host key or certificate, name and address). The user decides in the application which one it is; until then nothing is read from or written to the knowledge base for it.",
                    hosts.len()
                ),
            },
            Ok(Observation::Unidentified) => HostOf::Refused {
                status: "host_not_identified",
                message: format!("The host key or certificate of {session} could not be read, so the host cannot be identified and nothing is read from or written to the knowledge base for it."),
            },
            Err(RegistryError::OutsideWorkspace) => outside_host(session),
            Err(e) => HostOf::Refused { status: "registry_error", message: format!("The registry of hosts could not record the host: {e}") },
        }
    }

    /// The names of the whole registry, each checked for secrets: for the documents on disk, which are the person's. What an
    /// agent reads is made with [`KnowledgeLayer::seen`].
    pub(crate) fn catalog(&self) -> Catalog {
        crate::reader::names(&self.whole())
    }

    /// When the registry places the host in a system and the knowledge base still has unplaced notes of it (written
    /// before it had one, for example after a crash between the registry's write and the move), they move into the
    /// host's first system ([`partnerit_kb::Kb::assign_host`] does nothing when there are none).
    /// That is the first system of the whole record, not of what an agent sees of it: a note of another system must not move
    /// into the agent's.
    pub(crate) fn sync_placement(&self, host: &Host) {
        if let Some(first) = self.stored(&host.id).and_then(|h| h.systems.into_iter().next()) {
            let _ = self.kb.assign_host(&host.id, &first);
        }
    }

    /// The systems of a host that the view has, in the order the registry holds them (the order they were added). Empty while
    /// the host has none, and for a host the agent is only allowed to use ([`crate::reader::granted`]).
    pub(crate) fn systems_of(&self, host: &Host, view: &View) -> Vec<System> {
        view.systems_of(&host.id).unwrap_or_default()
    }

    /// One entry per system of a host for an agent: `{id, name, prefix, digest}` (and `open_issues` when `issues`).
    /// The first [`FULL_DIGESTS`] systems in placement order carry their digest; the others only name, prefix and a
    /// pointer to `kb_system`, so the result stays bounded however many systems a host has.
    pub(crate) async fn system_entries(&self, host: &Host, systems: &[System], issues: bool, view: &View) -> Vec<Value> {
        let seen = self.seen(view);
        let mut out = Vec::new();
        for (i, s) in systems.iter().enumerate() {
            let mut e = Self::system_json(s);
            if i < FULL_DIGESTS {
                e["digest"] = json!(self.kb.system_digest(&Target::System(s.id.clone()), seen.sight(), self.options.digest_bytes).unwrap_or_else(|e| format!("(the digest could not be made: {e})")));
                if issues {
                    e["open_issues"] = self.open_issues(host, Some(s), view).await;
                }
            } else {
                e["digest"] = Value::Null;
                if issues {
                    e["open_issues"] = Value::Null;
                }
                e["see"] = json!(format!("kb_system with system \"{}\" gives its digest, document and open issues", s.prefix));
            }
            out.push(e);
        }
        out
    }

    /// `{id, name, prefix}` of a system, the name checked for secrets.
    ///
    /// The copy of a system that was deleted on the server says so: what it holds may no longer be true, and nothing an agent
    /// adds to it reaches the server.
    pub(crate) fn system_json(s: &System) -> Value {
        let mut v = json!({"id": s.id, "name": clean(&s.name), "prefix": s.prefix});
        if let Some(d) = &s.deleted_on_server {
            v["deleted_on_server"] = json!({
                "at": d.deleted_at,
                "note": if d.kept {
                    "This system was deleted on the server. The person keeps this copy as a local one: it is not synchronised."
                } else {
                    "This system was deleted on the server. This computer still has its copy, which is not synchronised; the person decides in the PartnerIT window whether to remove it. Do not treat it as current without checking."
                },
            });
        }
        v
    }

    /// The newest complete run on a host and its age.
    pub(crate) fn last_collection(&self, host: &str) -> Option<(String, Duration)> {
        let newest = self.kb.runs(host).into_iter().filter(|r| r.complete).map(|r| r.collected_at).max()?;
        let age = parse_ts(&newest).map(|t| (OffsetDateTime::now_utc() - t).unsigned_abs()).unwrap_or(Duration::MAX);
        Some((newest, age))
    }

    /// The open issues of a system (or of an unassigned host in the general database, by its label), read without
    /// writing: no database is created. Bounded in time. An issue tied to a host (the label `host:<short id>`, the
    /// `host` of the `bd` tool) says so in `hosts` ([`KnowledgeLayer::issue_hosts`]); in a system's list those of `host`
    /// come first, so the bound does not hide them.
    /// The general database is closed to an agent in a workspace: it holds issues of no system, from any workspace.
    pub(crate) async fn open_issues(&self, host: &Host, system: Option<&System>, view: &View) -> Value {
        if system.is_none() && view.workspace().is_some() {
            let why = if crate::reader::granted(view, &host.id) {
                crate::reader::granted_text(host.kind)
            } else {
                format!("This {} is in no system, so it has no issues you can read: issues belong to a system. Place it with kb_add_host when you know its system.", host.kind.label())
            };
            return json!({"available": false, "message": why});
        }
        let Some(beads) = self.beads.clone() else {
            return json!({"available": false, "message": "The issue databases are not available in this build."});
        };
        let (target, label, database) = match system {
            Some(s) => match BeadsTarget::system(&s.id) {
                Ok(t) => (t, None, s.prefix.clone()),
                Err(e) => return json!({"available": false, "message": e.to_string()}),
            },
            None => {
                let label = format!("host:{}", host.short_id());
                (BeadsTarget::General, Some(label.clone()), format!("general (label {label})"))
            }
        };
        let shown = self.options.issues_shown;
        // The labels of records that were merged into this host and whose issues do not have its label yet.
        let waiting = self.systems.person().merges_with_issues_pending().into_iter().filter(|m| m.kept == host.id).map(|m| format!("host:{}", partnerit_kb::short_id(&m.absorbed)));
        let labels: Vec<Option<String>> = match label {
            None => vec![None],
            Some(own) => std::iter::once(own).chain(waiting).map(Some).collect(),
        };
        let read = tokio::task::spawn_blocking(move || -> Result<Vec<partnerit_beads::Issue>, String> {
            let Some(db) = beads.existing(target).map_err(|e| e.to_string())? else { return Ok(Vec::new()) };
            let mut found: Vec<partnerit_beads::Issue> = Vec::new();
            for label in labels {
                let list = db.list(&Filter { labels: label.into_iter().collect(), ..Filter::default() }).map_err(|e| e.to_string())?;
                found.extend(list.into_iter().filter(|i| !found.iter().any(|f| f.id == i.id)).collect::<Vec<_>>());
            }
            Ok(found)
        });
        match tokio::time::timeout(self.options.issues_wait, read).await {
            Ok(Ok(Ok(mut list))) => {
                let own = format!("host:{}", host.short_id());
                list.sort_by_key(|i| !i.labels.contains(&own));
                let first: Vec<Value> = list
                    .iter()
                    .take(shown)
                    .map(|i| {
                        let mut t: String = partnerit_secrets::redact(&i.title).text.chars().take(120).collect();
                        if i.title.chars().count() > 120 {
                            t.push('…');
                        }
                        let mut v = json!({"id": i.id, "title": t, "status": i.status});
                        let hosts = self.issue_hosts(&i.labels, host, system, view);
                        if !hosts.is_empty() {
                            v["hosts"] = json!(hosts);
                        }
                        v
                    })
                    .collect();
                json!({"database": database, "open": list.len(), "first": first, "read_with": "the bd tool (list, show)"})
            }
            Ok(Ok(Err(e))) => json!({"database": database, "available": false, "message": format!("the issues could not be read: {}", partnerit_secrets::redact(&e).text)}),
            Ok(Err(_)) => json!({"database": database, "available": false, "message": "the issue read was interrupted"}),
            Err(_) => json!({"database": database, "available": false, "message": "the issue database did not answer in time"}),
        }
    }

    /// The hosts an issue is tied to, from its labels `host:<short id>`: `{host, host_label, this_host?, note?}`. The label
    /// stays when the host leaves the system; `note` says so, because the label alone would point to nothing unnoticed. A
    /// merge gives it the kept host ([`crate::merge_hosts`]).
    fn issue_hosts(&self, labels: &[String], this: &Host, system: Option<&System>, view: &View) -> Vec<Value> {
        let hosts = view.hosts();
        // A label that the merge of its record has not reached yet is read as the kept host's.
        let current = |short: &str| view.merged_into(short).map_or_else(|| short.to_string(), |h| h.short_id());
        labels
            .iter()
            .filter_map(|l| l.strip_prefix("host:"))
            .map(|short| (short, current(short)))
            .map(|(short, now)| match hosts.iter().find(|h| h.short_id() == now) {
                Some(h) => {
                    let mut v = json!({"host": now, "host_label": host_label(h)});
                    if h.id == this.id {
                        v["this_host"] = json!(true);
                    }
                    if system.is_some_and(|s| !h.systems.contains(&s.id)) {
                        v["note"] = json!("this host is not in this system any more");
                    }
                    v
                }
                // The same words for a host outside the workspace and for none.
                None if view.workspace().is_some() => json!({"host": clean(short), "note": "no host of your workspace has this id"}),
                None => json!({"host": clean(short), "note": "no host of this registry has this id: its record was deleted, or the issue comes from another core"}),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_in_the_future_is_not_young() {
        let now = parse_ts("2026-12-30T12:00:00.000Z").unwrap();
        let day = Duration::from_secs(24 * 3600);
        let young = |at: &str| younger_at(now, at, day);
        assert!(young("2026-12-30T11:00:00.000Z") && young("2026-12-29T12:00:01.000Z") && !young("2026-12-29T12:00:00.000Z"));
        // The clocks of two computers differ a little; a clock that was wrong differs more.
        assert!(young("2026-12-30T12:10:00Z"));
        assert!(!young("2026-12-30T13:00:00.000Z") && !young("2027-12-30T12:00:00.000Z") && !young("no time"));
    }

    #[test]
    fn timestamps_and_ages() {
        let t = parse_ts("2026-12-08T10:11:12.345Z").unwrap();
        assert_eq!((t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second(), t.millisecond()), (2026, 12, 8, 10, 11, 12, 345));
        assert!(parse_ts("2026-13-08T10:11:12.345Z").is_none());
        assert!(parse_ts("garbage").is_none());
        assert_eq!(age_text(Duration::from_secs(90)), "1 minute(s)");
        assert_eq!(age_text(Duration::from_secs(5 * 3600)), "5 hour(s)");
        assert_eq!(age_text(Duration::from_secs(72 * 3600)), "3 day(s)");
    }

    #[test]
    fn a_secret_in_a_name_is_replaced() {
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        let c = clean(&format!("web {token}"));
        assert!(!c.contains(&token) && c.contains("[REDACTED:"), "{c}");
        assert_eq!(clean("web01"), "web01");
    }
}
