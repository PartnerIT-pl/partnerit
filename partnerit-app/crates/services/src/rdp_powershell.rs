//! The PowerShell of an RDP session in the window (job-0mrf): whether it runs, what the agents (and the person) run in it,
//! and the person's own command line and passwords. The logic is `partnerit_rdp_tools::powershell`; this module gives it the
//! page's shapes.
//!
//! # State
//!
//! Every row of kind `rdp` has `powershell` ([`PowerShellView`]); null on every other row, and absent from the rows of a
//! core that does not know it. `state` is one of
//! - `disabled`: this application runs no PowerShell worker,
//! - `not_started` (`reason` `no_drive`: the server refused the shared drive, it cannot start; `not_entered`: the line
//!   that starts it was not entered, because the desktop did not show the Run box or the typed text, so nothing ran;
//!   `no_heartbeat`: it was started and did not report; else null),
//! - `starting`, `idle`,
//! - `busy` with `busy`: the job, since when, whose (`by`, null when unknown) and the command, redacted,
//! - `ended` (`reason` `closed`: its window was closed or it ended by itself; `stopped`: it was asked to),
//! - `not_answering`: no heartbeat for more than 5 s (killed, frozen, or the drive hangs).
//!
//! The core looks at every session once a second, so a change arrives in the `sessions` event by itself.
//!
//! # Commands
//!
//! For the window only (`window_only` to a call that is not a window's link). A core without them does not name them in its
//! capabilities. Refusals of the session are `session_failed` with `{kind, detail}`.
//! - `rdp_powershell_view({name, after?, limit?})` answers [`PowerShellPage`]. Without `after`: the newest `limit` (50, at
//!   most 200) commands, oldest first. With `after` (the `next` of the last answer): the commands that are new or changed
//!   since, oldest change first; an entry replaces the one with the same `number`. `more`: ask again at once.
//! - `rdp_powershell_start({name})`: starts the worker, also in the place of one that runs or hangs. It types Win+R into the
//!   desktop, so the person must have control. Answers when PowerShell reported (up to 25 s; the row shows `starting`).
//! - `rdp_powershell_run({name, command})` answers `{job}` at once; the command goes behind those that wait. No approval
//!   gate and no time limit.
//! - `rdp_powershell_password({name, variable, account?, value})`: `value` becomes the SecureString `$variable`, or with
//!   `account` a PSCredential. Answers when the variable is set. It is removed before an agent uses this PowerShell
//!   again; when the person ran a command after it was set, the agent gets a new PowerShell in place of this one.
//!
//! The last three need the person's control (the pause of an agent's session, or the person's own session that is not
//! handed over). Kinds: `no_session`, `session_ended`, `not_paused`, `session_handing_over`, `session_handed_over`,
//! `no_worker`; start: `worker_disabled`, `no_drive`, `locked`, `worker_not_entered` (nothing ran, see `not_entered`),
//! `worker_not_started` (it was started and did not report); run: `usage`, `bad_command`, `too_many_commands`, `drive_failed`; password: `bad_variable`, `bad_account`, `bad_password_length`, `worker_busy`,
//! `password_not_set`.
//!
//! # Event
//!
//! `rdp-powershell` with `{name, revision}`: the commands of this session changed; `revision` is the number of the last
//! change. A page that shows them asks `rdp_powershell_view` with its `next` when `revision` is larger. The texts are not in
//! the event.

use crate::error::ApiError;
use crate::rdp::{emit_rows, failed};
use crate::rdp_prompts::Password;
use crate::services::Services;
use crate::sessions::{remote_text, HolderView};
use crate::ui::{self, UiPort};
use partnerit_identity::ConversationId;
use partnerit_rdp_tools::powershell::{By, Entry, Kind, Status};
use partnerit_rdp_tools::RdpManager;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;

pub const EVENT: &str = "rdp-powershell";

/// Who ran a command.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ByView {
    Agent { agent: HolderView },
    Person { name: String },
    /// PartnerIT itself: the measurement of a command that waits for approval, the scripts around a password.
    Application,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BusyView {
    pub job: String,
    pub since_ms: u64,
    pub by: Option<ByView>,
    /// The tool and the label of a command of another part of PartnerIT (a knowledge base collector).
    pub tool: Option<String>,
    pub label: Option<String>,
    /// Redacted, at most 1000 characters.
    pub command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PowerShellView {
    pub state: &'static str,
    pub since_ms: u64,
    pub reason: Option<&'static str>,
    pub busy: Option<BusyView>,
}

/// One command.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntryView {
    /// Its place in the session, from 1: the key of the entry.
    pub number: u64,
    pub job: String,
    pub by: ByView,
    pub tool: Option<String>,
    pub label: Option<String>,
    /// `command`, or `password` (then `command` is the variable, for example `$db`).
    pub kind: &'static str,
    /// Redacted.
    pub command: String,
    pub command_cut: bool,
    /// `waiting`, `running`, `done`, `timed_out` (with `ran` it may still run), `not_run` (taken out of the queue) or
    /// `unknown` (its PowerShell ended or was replaced, or nobody waits for it any more).
    pub state: &'static str,
    pub ran: bool,
    pub at_ms: u64,
    pub started_ms: Option<u64>,
    pub ended_ms: Option<u64>,
    pub exit_code: Option<i32>,
    /// Redacted, at most 64 KiB; null until the command ends (PowerShell writes the output at the end).
    pub output: Option<String>,
    /// The size of the whole output, in bytes, when `output` is only its beginning.
    pub output_cut_from: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PowerShellPage {
    pub powershell: PowerShellView,
    pub entries: Vec<EntryView>,
    pub next: u64,
    pub more: bool,
    /// Without `after`: there are older commands, or there were and they are not kept any more.
    pub earlier: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Started {
    pub job: String,
}

#[derive(Clone, Serialize)]
struct Changed<'a> {
    name: &'a str,
    revision: u64,
}

fn by_view(by: &By, holder: &impl Fn(&ConversationId) -> HolderView) -> ByView {
    match by {
        By::Agent(c) => ByView::Agent { agent: holder(c) },
        By::Person(name) => ByView::Person { name: name.clone() },
        By::Application => ByView::Application,
    }
}

/// The state for a row, with the agents' view from `holder`.
pub fn view(st: &Status, holder: &impl Fn(&ConversationId) -> HolderView) -> PowerShellView {
    PowerShellView {
        state: st.state.as_str(),
        since_ms: st.since_ms,
        reason: st.reason,
        busy: st.busy.as_ref().map(|b| BusyView {
            job: b.job.clone(),
            since_ms: b.since_ms,
            by: b.by.as_ref().map(|by| by_view(by, holder)),
            tool: b.label.as_ref().map(|(t, _)| t.clone()),
            label: b.label.as_ref().map(|(_, l)| l.clone()),
            command: b.command.as_deref().map(remote_text),
        }),
    }
}

fn entry_view(e: Entry, holder: &impl Fn(&ConversationId) -> HolderView) -> EntryView {
    let by = by_view(&e.by, holder);
    let (tool, label) = e.label.unzip();
    EntryView {
        number: e.number,
        job: e.job,
        by,
        tool,
        label,
        kind: match e.kind {
            Kind::Command => "command",
            Kind::Password => "password",
        },
        command: e.command,
        command_cut: e.command_cut,
        state: e.state.as_str(),
        ran: e.ran,
        at_ms: e.at_ms,
        started_ms: e.started_ms,
        ended_ms: e.ended_ms,
        exit_code: e.exit_code,
        output: e.output,
        output_cut_from: e.output_cut_from,
    }
}

/// [`rdp_powershell_view`] of one manager.
pub fn page_with(rdp: &RdpManager, name: &str, after: Option<u64>, limit: Option<usize>, holder: impl Fn(&ConversationId) -> HolderView) -> Result<PowerShellPage, ApiError> {
    let (st, p) = rdp.powershell_view(name, after, limit).map_err(failed)?;
    Ok(PowerShellPage {
        powershell: view(&st, &holder),
        entries: p.entries.into_iter().map(|e| entry_view(e, &holder)).collect(),
        next: p.next,
        more: p.more,
        earlier: p.earlier,
    })
}

/// Sends [`EVENT`] for every session whose commands changed since `seen`.
pub fn emit_changes(ui: &Arc<dyn UiPort>, rdp: &RdpManager, seen: &mut HashMap<String, u64>) {
    let now = rdp.powershell_revisions();
    seen.retain(|n, _| now.iter().any(|(name, _)| name == n));
    for (name, revision) in now {
        // A new session of the same name counts from the start again.
        if seen.insert(name.clone(), revision).unwrap_or(0) != revision {
            ui::emit(&**ui, EVENT, Changed { name: &name, revision });
        }
    }
}

pub fn rdp_powershell_view(services: &Arc<Services>, name: String, after: Option<u64>, limit: Option<usize>) -> Result<PowerShellPage, ApiError> {
    let r = services.require()?;
    page_with(&r.rdp.mgr, &name, after, limit, |c| crate::sessions::holder_view(&r.agents, c))
}

pub async fn rdp_powershell_start(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let done = r.rdp.mgr.user_powershell_start(&name, &services.user_label()).await;
    emit_rows(services);
    done.map_err(failed)
}

pub async fn rdp_powershell_run(services: &Arc<Services>, name: String, command: String) -> Result<Started, ApiError> {
    let r = services.require()?;
    let job = r.rdp.mgr.user_powershell_run(&name, &services.user_label(), &command).await.map_err(failed)?;
    Ok(Started { job })
}

pub async fn rdp_powershell_password(services: &Arc<Services>, name: String, variable: String, account: Option<String>, value: Password) -> Result<(), ApiError> {
    let r = services.require()?;
    r.rdp.mgr.user_powershell_password(&name, &services.user_label(), &variable, account.as_deref(), value.secret()).await.map_err(failed)
}
