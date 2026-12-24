//! One collection run on a host through its SSH session, or through the PowerShell worker of its RDP session.
//!
//! 1. The session's host is found in the registry (see [`crate::KnowledgeLayer`] and [`crate::sources`]); a host the
//!    registry is not sure of is not collected. VNC and web sessions run no commands and collect nothing.
//! 2. The user's switches: a collection turned off types nothing.
//! 3. The platform. Over RDP it is Windows; one read-only probe ([`partnerit_kb::WINDOWS_ADMIN_PROBE`], labelled
//!    `kb.admin`) says whether the account has an administrator's rights, which the privileged collectors need. Over
//!    SSH: one read-only probe, `uname -s`, labelled `kb.platform`. The SSH layer knows the shell (always a
//!    POSIX shell: other shells fail its detection) and the host name, not the system. The probe's identity says
//!    whether the session runs as root now (it is read with this command, so it is current also after a
//!    `tmux_ssh_su`). A platform without collectors over SSH (anything but Linux and FreeBSD) collects nothing and
//!    says so (a Windows host is described through its RDP session).
//! 4. [`partnerit_kb::plan`] with the switched-off collectors and the root flag; collectors still fresh are skipped unless
//!    `refresh` is given.
//! 5. Each command goes through [`partnerit_ssh::SshManager::run_labelled`]: the checks of `tmux_ssh_run` (the user's
//!    pause, the lease of the calling conversation, the guard, the free prompt), visible in the terminal, and one
//!    audit record per command with the collector id. It is wrapped as `( <command> ) 2>/dev/null | head -c <bound+1>`:
//!    the subshell keeps the collectors' shell variables (`re`, `t`, `m`) out of the user's session, standard error
//!    stays out of the terminal, and the output is cut on the server to the collector's bound plus one byte (so a cut
//!    is recognised: [`partnerit_kb::parse`] marks an output that reaches the bound incomplete). The pipe's exit code is
//!    `head`'s; the end mark `== end` is what proves a whole output. The marker protocol of `partnerit-term-proto` returns
//!    only the command's own output (not the echoed command, not the prompt), and that goes to
//!    [`partnerit_kb::Kb::record_run`]. Over RDP each command goes through the source's
//!    [`crate::SessionSource::run_powershell`] (for the application, `RdpManager::exec_labelled`: the lease, the pause,
//!    the guard without an approval, the running worker), recorded as `rdp_exec_sent` / `rdp_exec_result` with `tool`
//!    and `label`; its output is cut here to the collector's bound.
//! 6. A command that fails (refused by the guard, timed out, a broken protocol) is recorded as an incomplete run.
//!    A time-out leaves the terminal marked BLOCKED by the SSH layer, as for `tmux_ssh_run` (over RDP the worker is
//!    still busy with the command): the collection stops there and the report says how to recover. It also stops when the session is no longer at a free prompt, when
//!    the user pauses it, when another conversation has taken it, or when the time budget is spent (checked before
//!    each command; a running command is never cut, which would leave the terminal blocked). What did not run is
//!    listed as `not_run`.
//! 7. Each secret the knowledge base found in an output is one incident (route `tool_result`, tool `kb_collect`, by
//!    rule and fact key, never the text); the value is stored as its marker.
//! 8. The documents of the host and of each of its systems are written; `kb_collected` goes to the audit log.

use std::time::{Duration, Instant};

use partnerit_audit::{Context, Event, Reach, Reached};
use partnerit_identity::ConversationId;
use partnerit_kb::{collectors, plan, CollectorCommand, CollectorRun, Confidence, Platform, PlanOptions, Target, Value as FactValue, SSH_HOST_KEYS_KEY};
use partnerit_secrets::{incident_id, Detected, Incident, Location, Origin, Route, State, Where, Who};
use partnerit_systems::{Host, Identification, System};
use serde::Serialize;
use serde_json::json;

use crate::layer::{age_text, host_label, parse_ts, HostOf, KnowledgeLayer, SessionRef};
use crate::sources::SessionSource;

/// The tool name in the audit records and incidents of a collection.
pub const COLLECT_TOOL: &str = "kb_collect";
/// The label of the platform probe.
pub const PLATFORM_PROBE: &str = "uname -s";
/// The kinds of a command channel's failure that mean nothing ran: the collection stops before the next collector.
const NOTHING_RAN: &[&str] = &["paused_by_user", "paused", "held_by_other_conversation", "no_session", "session_ended", "connecting", "no_worker", "locked", "drive_failed"];

/// The keys are also those of a host that is not the agent's to join.
const NOT_JOINED: &str = "The SSH host keys of this machine did not settle which record it is, so nothing was joined. The user decides in the application.";

/// The channel the collectors' commands go through.
enum Channel {
    Ssh(std::sync::Arc<partnerit_ssh::SshManager>),
    PowerShell(std::sync::Arc<dyn SessionSource>),
}
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Who asked: the calling conversation and its call.
#[derive(Debug, Clone)]
pub struct Caller {
    pub conversation: ConversationId,
    /// `claude` or `copilot`.
    pub cli: String,
    pub call_id: String,
    /// What the conversation may see and reach, as it was when the call arrived.
    pub scope: partnerit_mcp::LaunchScope,
}

/// What the agent asked for.
#[derive(Debug, Clone, Default)]
pub struct CollectRequest {
    pub session: Option<String>,
    /// `ssh` or `rdp`, when the session's name alone does not say it.
    pub protocol: Option<String>,
    /// Only these collectors (by id); `None`: every collector of the platform.
    pub collectors: Option<Vec<String>>,
    /// Run collectors even when their last complete run is within the freshness window.
    pub refresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Ran; `complete` says whether the output was whole and understood.
    Run,
    /// Its last complete run is within the freshness window.
    Fresh,
    /// Switched off by the user, needs root, or is for another platform.
    Skipped,
    /// The command failed; recorded as an incomplete run.
    Failed,
    /// Not started: the collection stopped before it (time budget, session not free, pause, lease).
    NotRun,
}

/// One collector in the report.
#[derive(Debug, Clone, Serialize)]
pub struct CollectorReport {
    pub collector: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub complete: Option<bool>,
    pub added: usize,
    pub superseded: usize,
    pub unchanged: usize,
    pub gone: usize,
    /// Current facts of this collector shown as "to be confirmed".
    pub to_confirm: usize,
    /// Secrets found in the output (stored as markers, each an incident).
    pub secrets: usize,
    pub seconds: f64,
}

impl CollectorReport {
    pub(crate) fn new(collector: &str, status: Status, reason: Option<String>) -> CollectorReport {
        CollectorReport { collector: collector.to_string(), status, reason, complete: None, added: 0, superseded: 0, unchanged: 0, gone: 0, to_confirm: 0, secrets: 0, seconds: 0.0 }
    }
}

/// The result of a collection.
#[derive(Debug, Clone, Serialize)]
pub struct CollectReport {
    pub session: String,
    /// `ssh` or `rdp`.
    pub protocol: &'static str,
    pub host: String,
    pub host_label: String,
    /// The systems of the host, `{id, name, prefix}` each, in placement order; empty while it has none. The facts of the
    /// collection belong to the host and show in all of them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub systems: Vec<serde_json::Value>,
    /// `collected`, `partial`, `nothing_to_run`, `disabled`, `unsupported_platform`.
    pub outcome: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<&'static str>,
    pub root: bool,
    pub collectors: Vec<CollectorReport>,
    /// Collectors the user switched off for the host or any of its systems.
    pub disabled_by_user: Vec<String>,
    pub documents_written: Vec<String>,
    /// What the SSH host keys read from a Windows machine made of its host record (see [`KnowledgeLayer::identify_machine`]):
    /// absent when they were not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub seconds: f64,
    pub budget_seconds: u64,
}

/// A refusal before anything was typed, for the tool's error.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub code: String,
    pub message: String,
    /// Only for `cluster_rebuilt` and `cluster_ambiguous`: what the person needs to decide (job-iwj4.13). The same call with
    /// a [`crate::Decision`] goes on.
    pub undecided: Option<crate::kube_check::Undecided>,
}

impl Refusal {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Refusal {
        Refusal { code: code.into(), message: message.into(), undecided: None }
    }

    pub(crate) fn undecided(mut self, u: crate::kube_check::Undecided) -> Refusal {
        self.undecided = Some(u);
        self
    }

    fn from_fail(f: &partnerit_ssh::Fail) -> Refusal {
        Refusal { code: f.kind.to_string(), message: f.message.clone(), undecided: None }
    }
}

/// The text typed for a collector command (see the module documentation).
///
/// The exit code the shell returns, and that goes to `record_run`, is the pipe's (`head`'s), not the collector's.
/// That loses nothing: every collector of `partnerit-kb` ends with `echo '== end'`, so its own status is 0 by design, and a
/// collector that fails, is interrupted or is cut by `head` has no end mark, which `partnerit-kb` records as an incomplete
/// run. `PIPESTATUS` would carry the inner status, but FreeBSD's `sh` has none.
pub fn wrapped_command(c: &CollectorCommand) -> String {
    format!("( {} ) 2>/dev/null | head -c {}", c.command, c.max_output_bytes + 1)
}

fn platform_of(uname: &str) -> Option<Platform> {
    match uname.lines().map(str::trim).find(|l| !l.is_empty())? {
        "Linux" => Some(Platform::Linux),
        "FreeBSD" => Some(Platform::Freebsd),
        _ => None,
    }
}

/// Who set a switch: `system <prefix>`, or `the host`.
pub(crate) fn source_name(t: &crate::settings::SettingsTarget, systems: &[System]) -> String {
    match t {
        crate::settings::SettingsTarget::Host(_) => "the host".to_string(),
        crate::settings::SettingsTarget::System(id) => match systems.iter().find(|s| s.id.eq_ignore_ascii_case(id)) {
            Some(s) => format!("system {}", s.prefix),
            None => "a system".to_string(),
        },
    }
}

/// The first line of a failure, bounded.
fn short(msg: &str) -> String {
    let l = msg.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    let mut s: String = l.chars().take(240).collect();
    if l.chars().count() > 240 {
        s.push('…');
    }
    s
}

impl KnowledgeLayer {
    /// Runs the collection (see the module documentation). An `Err` means nothing was typed (or only the platform
    /// probe, when it failed).
    pub async fn collect(&self, caller: &Caller, req: &CollectRequest) -> Result<CollectReport, Refusal> {
        let started = Instant::now();
        let who = &caller.conversation;
        let view = self.view_of(&caller.scope);
        let sref: SessionRef = self.find_session(who, &view, req.session.as_deref(), req.protocol.as_deref()).map_err(|(code, why)| Refusal::new(code, why))?;
        let channel = match &sref.source {
            None => Channel::Ssh(self.ssh().ok_or_else(|| Refusal::new("no_ssh", "The SSH layer is not available."))?),
            Some(src) if src.runs_powershell() => Channel::PowerShell(src.clone()),
            Some(_) => {
                return Err(Refusal::new(
                    "unsupported_protocol",
                    format!("A {} session runs no commands, so nothing is collected through it. Record what you see in it with kb_fact.", sref.protocol),
                ))
            }
        };
        let session = sref.name.clone();
        if let Some(ids) = &req.collectors {
            let unknown: Vec<&String> = ids.iter().filter(|i| partnerit_kb::collector(i).is_none()).collect();
            if !unknown.is_empty() || ids.is_empty() {
                let (over, known): (&str, Vec<&str>) = match channel {
                    Channel::Ssh(_) => ("SSH", collectors().iter().filter(|c| c.platform != Platform::Windows).map(|c| c.id).collect()),
                    Channel::PowerShell(_) => ("RDP", collectors().iter().filter(|c| c.platform == Platform::Windows).map(|c| c.id).collect()),
                };
                return Err(Refusal::new(
                    "usage",
                    format!("Unknown collector(s): {}. Known over {over}: {}. Leave `collectors` out to run them all.", unknown.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>().join(", "), known.join(", ")),
                ));
            }
        }
        let session_key = self.session_key_of(&sref);
        let mut host = match self.host_of(&sref, &view) {
            HostOf::Known(h) => h,
            HostOf::Refused { status, message } => return Err(Refusal::new(status, message)),
        };
        // No session resolves to another kind; the host collectors must never write into a cluster's record.
        if !host.is_host() {
            return Err(Refusal::new("not_a_host", format!("{} is a {}, not a host: the collectors of hosts do not run for it.", host_label(&host), host.kind.label())));
        }
        self.sync_placement(&host);
        let systems = self.systems_of(&host, &view);
        // The host's own switches keep applying after it has systems; the effective ones are the union (owner, 2026-12-10), so
        // placing a host never starts a collector someone switched off on it. Every system of the host counts, also one the agent
        // may not see: the report calls that one "a system".
        let effective = self.settings.effective(&host.id, &self.stored(&host.id).map(|h| h.systems).unwrap_or_default());
        let switches = effective.switches.clone();
        // Who switched `collector` off, for the report ("system web1", "the host").
        let who_off = |collector: &str| -> String {
            let names: Vec<String> = effective.sources.iter().filter(|(_, sw)| sw.disabled.iter().any(|d| d == collector)).map(|(t, _)| source_name(t, &systems)).collect();
            names.join(", ")
        };
        let mut report = CollectReport {
            session: session.clone(),
            protocol: sref.protocol,
            host: host.id.clone(),
            host_label: host_label(&host),
            systems: systems.iter().map(KnowledgeLayer::system_json).collect(),
            outcome: "collected",
            message: String::new(),
            platform: None,
            root: false,
            collectors: Vec::new(),
            disabled_by_user: switches.disabled.clone(),
            documents_written: Vec::new(),
            machine: None,
            seconds: 0.0,
            budget_seconds: self.options.budget.as_secs(),
        };
        if switches.collection_disabled {
            report.outcome = "disabled";
            let off: Vec<String> = effective.sources.iter().filter(|(_, sw)| sw.collection_disabled).map(|(t, _)| source_name(t, &systems)).collect();
            report.message = format!("The user has turned the collection off for {}. Nothing was typed. Use kb_system for what is already known.", off.join(", "));
            return Ok(report);
        }

        // The platform probe: the first thing sent, after the pause and lease checks of the channel.
        let platform = match &channel {
            Channel::Ssh(ssh) => {
                let probe = ssh.run_labelled(who, &session, PLATFORM_PROBE, PROBE_TIMEOUT, COLLECT_TOOL, "kb.platform").await.map_err(|f| Refusal::from_fail(&f))?;
                report.root = probe.identity.starts_with("0:");
                let Some(platform) = platform_of(&probe.output) else {
                    let seen: String = probe.output.trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(40).collect();
                    report.outcome = "unsupported_platform";
                    report.message = format!(
                        "The host reports the system {seen:?}. Collectors over SSH exist for Linux and FreeBSD only, so nothing was collected. A Windows host is described through its RDP session: kb_collect with that session."
                    );
                    report.seconds = started.elapsed().as_secs_f64();
                    self.record_collected(caller, &session, session_key.as_deref(), &host, &report);
                    return Ok(report);
                };
                platform
            }
            Channel::PowerShell(src) => {
                let probe = src.run_powershell(who, &session, partnerit_kb::WINDOWS_ADMIN_PROBE, PROBE_TIMEOUT, COLLECT_TOOL, "kb.admin").await.map_err(|f| Refusal::new(f.kind, f.message))?;
                report.root = probe.output.trim().eq_ignore_ascii_case("true");
                Platform::Windows
            }
        };
        report.platform = Some(platform.as_str());

        let planned = plan(platform, &PlanOptions { privileged: report.root, disabled: switches.disabled.clone() });
        let requested = |id: &str| req.collectors.as_ref().is_none_or(|l| l.iter().any(|x| x == id));
        let last_runs = self.kb.runs(&host.id);
        let mut to_run: Vec<CollectorCommand> = Vec::new();
        for c in collectors().iter().filter(|c| c.platform == platform && requested(c.id)) {
            if switches.disabled.iter().any(|d| d == c.id) {
                report.collectors.push(CollectorReport::new(c.id, Status::Skipped, Some(format!("switched off by the user for {}", who_off(c.id)))));
                continue;
            }
            let Some(cmd) = planned.iter().find(|p| p.collector == c.id) else {
                let why = match channel {
                    Channel::Ssh(_) => "needs root; the session does not run as root (tmux_ssh_su, then kb_collect with this collector, to include it)",
                    Channel::PowerShell(_) => "needs an administrator's rights; the RDP session's account has none (a session of an administrator account includes it)",
                };
                report.collectors.push(CollectorReport::new(c.id, Status::Skipped, Some(why.into())));
                continue;
            };
            if !req.refresh {
                let fresh = last_runs.iter().find(|r| r.collector == c.id && r.complete).and_then(|r| parse_ts(&r.collected_at).map(|t| (r.collected_at.clone(), t)));
                if let Some((at, t)) = fresh {
                    let age = (time::OffsetDateTime::now_utc() - t).unsigned_abs();
                    if age < self.options.freshness {
                        report.collectors.push(CollectorReport::new(c.id, Status::Fresh, Some(format!("last complete run {} ago ({at}); `refresh` runs it again", age_text(age)))));
                        continue;
                    }
                }
            }
            to_run.push(cmd.clone());
        }
        // Requested collectors of another platform.
        for id in req.collectors.iter().flatten() {
            if partnerit_kb::collector(id).is_some_and(|c| c.platform != platform) {
                report.collectors.push(CollectorReport::new(id, Status::Skipped, Some(format!("for another platform; the host runs {}", platform.as_str()))));
            }
        }

        let catalog_needed = !to_run.is_empty();
        let mut stopped: Option<String> = None;
        for c in &to_run {
            if let Some(why) = &stopped {
                report.collectors.push(CollectorReport::new(&c.collector, Status::NotRun, Some(why.clone())));
                continue;
            }
            if started.elapsed() >= self.options.budget {
                let why = format!("the time budget of {} s was spent", self.options.budget.as_secs());
                stopped = Some(why.clone());
                report.collectors.push(CollectorReport::new(&c.collector, Status::NotRun, Some(why)));
                continue;
            }
            let t0 = Instant::now();
            let timeout = Duration::from_secs(u64::from(c.timeout_secs));
            let r: Result<(String, Option<i32>), (String, String)> = match &channel {
                Channel::Ssh(ssh) => ssh.run_labelled(who, &session, &wrapped_command(c), timeout, COLLECT_TOOL, &c.collector).await.map(|o| (o.output, Some(o.exit_code))).map_err(|f| (f.kind.to_string(), f.message)),
                // The PowerShell commands are sent as they are: they print one JSON document and silence their own
                // errors (`$ErrorActionPreference`); the bound is applied to the output below.
                Channel::PowerShell(src) => src.run_powershell(who, &session, &c.command, timeout, COLLECT_TOOL, &c.collector).await.map(|o| (o.output, o.exit_code)).map_err(|f| (f.kind, f.message)),
            };
            let mut entry = CollectorReport::new(&c.collector, Status::Run, None);
            let (output, exit_code) = match r {
                Ok((out, exit_code)) => {
                    let mut out = out;
                    if out.len() > c.max_output_bytes {
                        let mut end = c.max_output_bytes;
                        while !out.is_char_boundary(end) {
                            end -= 1;
                        }
                        out.truncate(end);
                    }
                    (out, exit_code)
                }
                Err((kind, message)) => {
                    if NOTHING_RAN.contains(&kind.as_str()) {
                        let why = format!("{kind}: {}", short(&message));
                        stopped = Some(format!("the collection stopped: {why}"));
                        report.collectors.push(CollectorReport::new(&c.collector, Status::NotRun, Some(why)));
                        continue;
                    }
                    if matches!(channel, Channel::PowerShell(_)) && kind == "timeout" {
                        stopped = Some(format!(
                            "the collection stopped: {} took longer than {} s and the worker may still be running it; check it with tmux_rdp_worker (action status) before using the session",
                            c.collector, c.timeout_secs
                        ));
                    }
                    entry.status = Status::Failed;
                    entry.reason = Some(format!("{kind}: {}", short(&message)));
                    (String::new(), None)
                }
            };
            match self.kb.record_run(&host.id, &CollectorRun { collector: c.collector.clone(), output, exit_code }, None) {
                Ok(outcome) => {
                    entry.complete = Some(outcome.complete);
                    entry.added = outcome.added;
                    entry.superseded = outcome.superseded;
                    entry.unchanged = outcome.unchanged;
                    entry.gone = outcome.gone;
                    entry.secrets = outcome.secrets.len();
                    for s in &outcome.secrets {
                        self.incidents.record_detected(self.collect_incident(Some(&caller.conversation), &caller.call_id, session_key.clone(), &host, s, &c.collector));
                    }
                    if entry.status == Status::Run && !outcome.complete {
                        let why: Vec<String> = outcome.unparsed.iter().filter(|u| u.part == "(output)").map(|u| u.reason.clone()).collect();
                        if !why.is_empty() {
                            entry.reason = Some(format!("incomplete: {}", why.join("; ")));
                        }
                    }
                }
                Err(e) => {
                    entry.status = Status::Failed;
                    entry.reason = Some(format!("not recorded: {e}"));
                }
            }
            entry.to_confirm = self.kb.facts(&host.id).iter().filter(|f| f.collector == c.collector && f.confidence == Confidence::ToConfirm).count();
            entry.seconds = (t0.elapsed().as_secs_f64() * 10.0).round() / 10.0;
            let failed = entry.status == Status::Failed;
            report.collectors.push(entry);
            if let (true, Channel::Ssh(ssh)) = (failed && stopped.is_none(), &channel) {
                // The session must still be at a free prompt for the next command; a time-out leaves it BLOCKED.
                let state = ssh.list().into_iter().find(|s| s.name == session).map(|s| s.state).unwrap_or("CLOSED");
                if state != "READY" {
                    stopped = Some(format!(
                        "the collection stopped: the session is {state} after the failed command; check it with tmux_ssh_status and tmux_ssh_capture (a hanging command stops with tmux_ssh_keys [\"C-c\"])"
                    ));
                }
            }
        }

        // The SSH host keys of the machine, read through this session now or earlier, may be the other half of a host the registry
        // knows from SSH: the records are joined before the documents are written.
        let systems = if matches!(channel, Channel::PowerShell(_)) {
            let mut systems = systems;
            self.identify_machine(caller, &session, session_key.as_deref(), &mut host, &mut systems, &mut report);
            systems
        } else {
            systems
        };
        report.host = host.id.clone();
        report.host_label = host_label(&host);
        report.systems = systems.iter().map(KnowledgeLayer::system_json).collect();
        if catalog_needed {
            let catalog = self.catalog();
            // The host's document and the document of each of its systems: the facts belong to the host and show in all.
            let mut targets = vec![Target::Host(host.id.clone())];
            targets.extend(self.stored(&host.id).map(|h| h.systems).unwrap_or_default().into_iter().map(Target::System));
            for t in targets {
                match self.kb.write_document(&t, &catalog) {
                    // The document of a system outside the workspace is written and not mentioned.
                    _ if matches!(&t, Target::System(s) if !host.systems.contains(s)) => {}
                    Ok(_) => report.documents_written.push(t.document_id()),
                    Err(e) => report.message.push_str(&format!("The document {} could not be written: {e}. ", t.document_id())),
                }
            }
        }
        let count = |st: Status| report.collectors.iter().filter(|c| c.status == st).count();
        let (run, failed, not_run) = (count(Status::Run), count(Status::Failed), count(Status::NotRun));
        report.outcome = if run + failed == 0 {
            "nothing_to_run"
        } else if failed + not_run > 0 {
            "partial"
        } else {
            "collected"
        };
        let msg = match report.outcome {
            "nothing_to_run" if not_run > 0 => "Nothing was run.".to_string(),
            "nothing_to_run" => "Nothing to run: every requested collector is fresh, switched off or needs root. Use kb_system to read what is known; `refresh` collects again.".to_string(),
            _ => format!("{run} collector(s) ran, {failed} failed, {not_run} not run. The facts are in the knowledge base; read them with kb_system."),
        };
        report.message = format!("{msg} {}", report.message).trim().to_string();
        if let Some(why) = &stopped {
            report.message.push_str(&format!(" Stopped early: {why}."));
        }
        report.seconds = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
        self.record_collected(caller, &session, session_key.as_deref(), &host, &report);
        Ok(report)
    }

    pub(crate) fn collect_incident(&self, conversation: Option<&ConversationId>, call_id: &str, key: Option<String>, host: &Host, s: &partnerit_kb::SecretHit, collector: &str) -> Detected {
        let user = self.ssh().and_then(|m| m.settings().user_id.clone());
        // For the person: every system of the record counts.
        let systems = self.stored(&host.id).map_or_else(|| host.systems.clone(), |h| h.systems);
        let shown = s.shown.clone();
        let excerpt = shown.as_ref().map(|s| s.excerpt.clone());
        let incident = Incident {
            id: incident_id(),
            who: Who { user, conversation: conversation.cloned() },
            // The system, or the host while it has none (the rule of the SSH routes).
            // Several systems: the host's id, as the facts belong to the host and no one system is meant.
            where_: Where { system: Some(if let [only] = systems.as_slice() { only.clone() } else { host.id.clone() }), host: Some(host.id.clone()), session: key },
            detected_at: partnerit_audit::format_rfc3339_millis(time::OffsetDateTime::now_utc()),
            route: Route::ToolResult,
            rule: s.rule.clone(),
            secret_type: s.kind.clone(),
            marker: None,
            location: Location {
                origin: Origin::ToolCall { tool: COLLECT_TOOL.into(), call_id: call_id.to_string() },
                field: Some(match &s.key {
                    Some(k) => format!("{collector}:{k}"),
                    None => collector.to_string(),
                }),
                line: None,
                offset: None,
            },
            // Printed on the host; stored and shown only as its marker.
            reached: Reached { model: Reach::No, host: Reach::Yes, disk: Reach::No },
            state: State::Open,
            correlation: None,
            occurrences: 1,
            format: s.format,
            agent_tool: None,
            subject: None,
            command: None,
            excerpt_missing: excerpt.as_ref().and_then(|e| e.as_ref().err().copied()),
            excerpt: excerpt.and_then(Result::ok),
        };
        Detected { incident, evidence: shown.and_then(|s| s.evidence) }
    }

    /// The SSH host keys a machine reported over its RDP session ([`partnerit_kb::SSH_HOST_KEYS_COLLECTOR`]). The host record of its SSH
    /// connection has no RDP certificate, so one machine reached over both channels would be two hosts. The keys are public
    /// and the machine can report any, so alone they are a hint. The registry decides
    /// ([`partnerit_systems::Registry::identify`]):
    /// - one other host of the same machine (the names agree, or one is unknown) has them, and SSH saw the key at the
    ///   address of this host: the two records are joined, the knowledge base first ([`partnerit_kb::Kb::merge_host`],
    ///   repeatable), then the registry; the older record stays and `host` and `systems` become the joined host's;
    /// - one other host has them, but was reached somewhere else: nothing changes, the report says what would prove it;
    /// - no other host has the keys: nothing changes; the first SSH connection makes the record that the next collection joins;
    /// - the other hosts have another name (clones of an image) or are several: nothing changes, the report says so.
    ///
    /// Never by name and address alone. Without the keys (no OpenSSH server, unreadable files, the collector switched
    /// off) nothing here runs and the machine stays two hosts until a later collection supplies them.
    ///
    /// Two records are one only when the agent has both in its workspace: joining one of another workspace would put the machine
    /// into two, which only the person decides. The report then says no more than that nothing was joined.
    fn identify_machine(&self, caller: &Caller, session: &str, session_key: Option<&str>, host: &mut Host, systems: &mut Vec<System>, report: &mut CollectReport) {
        let view = self.view_of(&caller.scope);
        let own = |id: &str| view.standing(id) == Some(partnerit_systems::Standing::InScope);
        // person(): the comparison and the join are the application's own work; what is named comes from the view.
        let registry = self.systems.person();
        let keys: Vec<partnerit_systems::Fingerprint> = match self.kb.facts(&host.id).into_iter().find(|f| f.key == SSH_HOST_KEYS_KEY) {
            Some(f) => match f.value {
                FactValue::List(l) => l.iter().filter_map(|k| crate::sources::parse_ssh_fingerprint(k)).collect(),
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
        if keys.is_empty() {
            return;
        }
        let note = match registry.identify(&host.id, &keys) {
            Ok(Identification::Unclaimed) => None,
            Ok(Identification::Unproven { host: other }) if !own(&other.id) => Some(NOT_JOINED.to_string()),
            Ok(Identification::Unproven { host: other }) => Some(format!(
                "This machine reports an SSH host key of the host {}. A report alone does not make them one machine, so nothing was joined. When they are one, an SSH connection to the address of this RDP session (port 22) shows the key there, and the next kb_collect of this session joins them.",
                host_label(&other)
            )),
            Ok(Identification::SameMachine { keep, absorb }) if !own(&keep) || !own(&absorb) => Some(NOT_JOINED.to_string()),
            Ok(Identification::SameMachine { keep, absorb }) => match registry.check_merge(&keep, &absorb).map_err(|e| e.to_string()).and_then(|()| self.kb.merge_host(&keep, &absorb).map_err(|e| e.to_string())).and_then(|moved| registry.merge_hosts(&keep, &absorb).map(|h| (moved, h)).map_err(|e| e.to_string())) {
                Ok((moved, joined)) => {
                    let ctx = Context {
                        user_id: self.ssh().and_then(|m| m.settings().user_id.clone()),
                        conversation: Some(caller.conversation.clone()),
                        system_id: if let [only] = joined.systems.as_slice() { Some(only.clone()) } else { None },
                        host_id: Some(joined.id.clone()),
                        session_key: session_key.map(str::to_string),
                    };
                    let data = json!({"session": session, "kept": keep, "absorbed": absorb, "facts": moved.facts, "agent_facts": moved.agent_facts, "notes": moved.notes, "evidence": "ssh-host-key"});
                    let _ = self.audit.append(&ctx, Event::Unknown { kind: "kb_host_merged".into(), data });
                    *host = view.host(&joined.id).unwrap_or(joined);
                    *systems = self.systems_of(host, &view);
                    self.sync_placement(host);
                    Some(format!(
                        "This machine's SSH host key is the one the host {} was recorded with over SSH: the two records were one machine and are joined ({} fact(s), {} agent fact(s), {} note(s) moved).",
                        partnerit_kb::short_id(&absorb),
                        moved.facts,
                        moved.agent_facts,
                        moved.notes
                    ))
                }
                Err(e) => Some(format!("The records of this machine could not be joined: {e}.")),
            },
            Ok(Identification::Clones { hosts } | Identification::Ambiguous { hosts }) if hosts.iter().any(|h| !own(&h.id)) => Some(NOT_JOINED.to_string()),
            Ok(Identification::Clones { hosts }) => Some(format!(
                "The SSH host keys of this machine are also those of {} host(s) under another machine name (clones of one image: {}), so they stay separate hosts.",
                hosts.len(),
                hosts.iter().map(host_label).collect::<Vec<_>>().join(", ")
            )),
            Ok(Identification::Ambiguous { hosts }) => Some(format!(
                "The SSH host keys of this machine are held by {} other host records ({}) that cannot be told apart; nothing was joined. The user decides in the application.",
                hosts.len(),
                hosts.iter().map(host_label).collect::<Vec<_>>().join(", ")
            )),
            Err(e) => Some(format!("The registry could not compare the SSH host keys: {e}.")),
        };
        report.machine = note;
    }

    fn record_collected(&self, caller: &Caller, session: &str, session_key: Option<&str>, host: &Host, r: &CollectReport) {
        // For the audit log, which is the person's: every system of the host.
        let systems = self.stored(&host.id).map(|h| h.systems).unwrap_or_default();
        let ssh = self.ssh();
        let ctx = Context {
            user_id: ssh.as_ref().and_then(|m| m.settings().user_id.clone()),
            conversation: Some(caller.conversation.clone()),
            // The audit context holds one system: the host's only one; with several, `data.systems` lists them all.
            system_id: if let [only] = systems.as_slice() { Some(only.clone()) } else { None },
            host_id: Some(host.id.clone()),
            session_key: session_key.map(str::to_string),
        };
        let count = |st: Status| r.collectors.iter().filter(|c| c.status == st).count();
        let sum = |f: fn(&CollectorReport) -> usize| r.collectors.iter().map(f).sum::<usize>();
        let data = json!({
            "session": session, "protocol": r.protocol, "host": host.id, "systems": systems, "platform": r.platform, "root": r.root, "outcome": r.outcome,
            "run": count(Status::Run), "fresh": count(Status::Fresh), "skipped": count(Status::Skipped), "failed": count(Status::Failed),
            "not_run": count(Status::NotRun), "added": sum(|c| c.added), "superseded": sum(|c| c.superseded), "gone": sum(|c| c.gone),
            "to_confirm": sum(|c| c.to_confirm), "secrets": sum(|c| c.secrets), "seconds": r.seconds,
        });
        let _ = self.audit.append(&ctx, Event::Unknown { kind: "kb_collected".into(), data });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wrapped commands pass the SSH layer's guard as the bare ones do (`partnerit-kb`'s `collectors_guard.rs`).
    #[test]
    fn every_wrapped_command_passes_the_ssh_guard() {
        for p in [Platform::Linux, Platform::Freebsd] {
            for c in plan(p, &PlanOptions { privileged: true, disabled: vec![] }) {
                let w = wrapped_command(&c);
                assert_eq!(partnerit_ssh::guard::decide(partnerit_term_proto::SendKind::Run, &w), None, "{}: {w}", c.collector);
                assert!(!w.contains('\n'));
            }
        }
        assert_eq!(partnerit_ssh::guard::decide(partnerit_term_proto::SendKind::Run, PLATFORM_PROBE), None);
    }

    #[test]
    fn platforms() {
        assert_eq!(platform_of("Linux\n"), Some(Platform::Linux));
        assert_eq!(platform_of("FreeBSD\n"), Some(Platform::Freebsd));
        assert_eq!(platform_of("Darwin\n"), None);
        assert_eq!(platform_of(""), None);
    }
}
