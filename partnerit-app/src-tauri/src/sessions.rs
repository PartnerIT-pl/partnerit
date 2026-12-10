//! The sessions panel's data and commands (work package 1.9, the counterpart of the owner's `ai-sesje` mod): every SSH
//! session of the window with who holds it and what it is doing, the user's pause ("take the keyboard") and the
//! view of a session's terminal in a tab.
//!
//! The data comes from the application's own state (`partnerit-ssh`'s session list, the leases, the job records, the
//! registry of hosts and systems, the agent launches), not from tmux or log files as in the original. Rows carry
//! summaries only: the last command is the same redacted text the audit record holds, a job is shown with its
//! redacted command; no output and no secret is in the event. RDP and VNC sessions do not exist in the window yet;
//! every row has a `kind` (`ssh` now) so they can join the list.
//!
//! The `sessions` event is sent when the list changes. The watcher looks at it every second and on every host event
//! (a tool call), because a lease that runs out or a command that returns is not an event of its own.

use crate::agents::Agents;
use crate::bundled_core::Manager;
use crate::error::ApiError;
use crate::services::{Running, Services};
use crate::terminals::Term;
use partnerit_identity::ConversationId;
use partnerit_ssh::{Fail, SessionInfo, SshManager};
use partnerit_systems::Registry;
use serde::Serialize;
use serde_json::json;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tauri::{AppHandle, State};

/// The event that carries the sessions to the page.
pub const EVENT: &str = "sessions";
const TICK: Duration = Duration::from_secs(1);

/// Who holds a session.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HolderView {
    /// `agent` (a launch of this window: `cli` and `terminal`, the tab), `selftest` (the window self-test; only in
    /// that build) or `other` (a conversation the window did not start).
    pub kind: &'static str,
    /// The short form of the conversation's identifier.
    pub id: String,
    pub cli: Option<&'static str>,
    pub terminal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PausedView {
    pub by: String,
    pub since_ms: u64,
}

/// A background job that is not known to have ended.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobView {
    pub id: String,
    /// The redacted command, cut to a summary.
    pub command: String,
    pub state: String,
    pub started_ms: u64,
}

/// The last command an agent typed. `state` is `ok` or `failed` (its exit code is known), `running` or `sent`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LastView {
    pub kind: String,
    pub text: String,
    pub at_ms: u64,
    pub exit_code: Option<i32>,
    pub state: &'static str,
    /// The short identifier of the conversation that typed it.
    pub conversation: Option<String>,
}

/// One session as the panel shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionRow {
    /// `ssh` (RDP and VNC will use their own).
    pub kind: &'static str,
    pub name: String,
    /// `user@host:port` as typed.
    pub target: String,
    /// The machine's own name (registry, else what its shell reported, else the address).
    pub host: String,
    /// The names of the systems the host belongs to, in the order they were added (a host may be in several); empty
    /// when it is in none, and the page then shows `host`.
    pub systems: Vec<String>,
    /// True when `systems` is not empty.
    pub system_assigned: bool,
    /// The account the shell runs as (changes with `su`).
    pub account: String,
    /// `connecting`, `ready` or `closed`.
    pub phase: &'static str,
    /// The library's state: `READY`, `BUSY`, `BLOCKED`, `CONNECTING`, `CLOSED`.
    pub state: &'static str,
    pub holder: Option<HolderView>,
    /// Seconds until the holder's lease runs out when it stays idle; the page counts down from the moment of the event.
    pub lease_left_secs: Option<u64>,
    pub paused: Option<PausedView>,
    pub jobs: Vec<JobView>,
    pub last_command: Option<LastView>,
}

/// `uid:account@machine` (the identity the remote shell reported) in its parts.
fn identity_parts(identity: &str) -> Option<(&str, &str)> {
    let (_, rest) = identity.split_once(':')?;
    rest.split_once('@')
}

/// The part of a target label `user@host:port` before and after the `@`, without the port.
fn target_parts(target: &str) -> (&str, &str) {
    let (user, rest) = target.split_once('@').unwrap_or(("", target));
    let host = rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest);
    (user, host)
}

fn holder_view(agents: &Agents, c: &ConversationId) -> HolderView {
    let id = c.short().to_string();
    if let Some((cli, terminal)) = agents.launch_of(c) {
        return HolderView { kind: "agent", id, cli: Some(cli), terminal: Some(terminal) };
    }
    #[cfg(feature = "ui-selftest")]
    if crate::selftest_tools::is_selftest(c) {
        return HolderView { kind: "selftest", id, cli: None, terminal: None };
    }
    HolderView { kind: "other", id, cli: None, terminal: None }
}

fn last_view(l: &partnerit_ssh::LastCommand, busy: bool) -> LastView {
    // The kinds are the library's `run`, `start`, `keys` and `send_raw`; only `run` has a result to wait for.
    let state = match l.exit_code {
        Some(0) => "ok",
        Some(_) => "failed",
        None if l.kind == "run" && busy => "running",
        None => "sent",
    };
    LastView {
        kind: l.kind.clone(),
        text: l.text.clone(),
        at_ms: l.at_ms,
        exit_code: l.exit_code,
        state,
        conversation: l.conversation.as_ref().map(|c| c.short().to_string()),
    }
}

/// The host label and the names of the systems of a session, from the registry's record of its host.
fn place(ssh: &SshManager, systems: Option<&Registry>, i: &SessionInfo) -> (String, Vec<String>) {
    let (_, target_host) = target_parts(&i.target);
    let from_shell = i.identity.as_deref().and_then(identity_parts).map(|(_, m)| m.to_string());
    let record = systems.zip(ssh.host_evidence(&i.name)).and_then(|(reg, ev)| {
        reg.hosts().into_iter().find(|h| {
            h.fingerprints.iter().any(|f| ev.fingerprints.iter().any(|e| e.kind == f.kind && e.value == f.value))
                || h.addresses.iter().any(|a| a.address == ev.address)
        })
    });
    let host = record
        .as_ref()
        .and_then(|h| h.machine_name.clone())
        .or(from_shell)
        .unwrap_or_else(|| target_host.to_string());
    let names = record.as_ref().zip(systems).map(|(h, reg)| system_names(reg, &h.id)).unwrap_or_default();
    (host, names)
}

/// The names of the systems a host is in, in placement order (none for an unknown host or a host in no system).
fn system_names(registry: &Registry, host_id: &str) -> Vec<String> {
    registry.systems_of(host_id).map(|v| v.into_iter().map(|s| s.name).collect()).unwrap_or_default()
}

/// The rows of every session.
pub fn rows(ssh: &SshManager, agents: &Agents, systems: Option<&Registry>) -> Vec<SessionRow> {
    let ttl = ssh.settings().lease_ttl.as_secs();
    let jobs = ssh.job_records();
    ssh.list()
        .into_iter()
        .map(|i| {
            let (host, systems) = place(ssh, systems, &i);
            let (target_user, _) = target_parts(&i.target);
            let account = i.identity.as_deref().and_then(identity_parts).map(|(a, _)| a).unwrap_or(target_user).to_string();
            let busy = i.state == "BUSY";
            SessionRow {
                kind: "ssh",
                host,
                system_assigned: !systems.is_empty(),
                systems,
                account,
                phase: match i.phase {
                    partnerit_ssh::Phase::Connecting => "connecting",
                    partnerit_ssh::Phase::Ready => "ready",
                    partnerit_ssh::Phase::Closed => "closed",
                },
                state: i.state,
                holder: i.holder.as_ref().map(|c| holder_view(agents, c)),
                lease_left_secs: i.holder.as_ref().map(|_| ttl.saturating_sub(i.idle_secs)),
                paused: i.paused.as_ref().map(|p| PausedView { by: p.by.clone(), since_ms: p.since_ms }),
                jobs: jobs
                    .iter()
                    .filter(|j| j.session == i.name && !j.ended)
                    .map(|j| JobView { id: j.job.clone(), command: j.command.clone(), state: j.state.clone(), started_ms: j.started_ms })
                    .collect(),
                last_command: i.last_command.as_ref().map(|l| last_view(l, busy)),
                name: i.name,
                target: i.target,
            }
        })
        .collect()
}

pub fn rows_of(r: &Running) -> Vec<SessionRow> {
    rows(&r.ssh, &r.agents, r.systems.as_deref())
}

pub fn emit(app: &AppHandle, rows: Vec<SessionRow>) {
    crate::page::emit(app, EVENT, rows);
}

/// Sends the `sessions` event whenever the list changes (the countdown of a lease is not a change). Holds weak
/// handles, so it never keeps the services alive.
pub fn watch(app: AppHandle, host: &partnerit_mcp::Host, ssh: &Arc<SshManager>, agents: &Arc<Agents>, systems: Option<&Arc<Registry>>) -> tauri::async_runtime::JoinHandle<()> {
    let mut events = host.subscribe();
    let (ssh, agents, systems): (Weak<SshManager>, Weak<Agents>, Option<Weak<Registry>>) =
        (Arc::downgrade(ssh), Arc::downgrade(agents), systems.map(Arc::downgrade));
    tauri::async_runtime::spawn(async move {
        let mut last: Option<Vec<SessionRow>> = None;
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                e = events.recv() => {
                    if matches!(e, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                        return;
                    }
                }
            }
            let (Some(ssh), Some(agents)) = (ssh.upgrade(), agents.upgrade()) else { return };
            let systems = systems.as_ref().and_then(Weak::upgrade);
            let now = rows(&ssh, &agents, systems.as_deref());
            let mut compare = now.clone();
            for r in &mut compare {
                r.lease_left_secs = None;
            }
            if last.as_ref() != Some(&compare) {
                last = Some(compare);
                emit(&app, now);
            }
        }
    })
}

// ---- commands of the page

fn failed(f: Fail) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": f.kind, "detail": f.message }))
}

/// The sessions (the page reads them once, then follows `sessions`).
#[tauri::command]
pub fn sessions_list(services: State<'_, Arc<Services>>) -> Vec<SessionRow> {
    services.running().map(|r| rows_of(&r)).unwrap_or_default()
}

/// The user takes the keyboard: the agents may not send anything to the session until it is handed back.
#[tauri::command]
pub fn session_pause(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    r.ssh.pause(&name, &services.user_label()).map_err(failed)?;
    emit(services.app(), rows_of(&r));
    Ok(())
}

/// The user hands the session back to the agents.
#[tauri::command]
pub fn session_resume(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    r.ssh.resume(&name, &services.user_label()).map_err(failed)?;
    emit(services.app(), rows_of(&r));
    Ok(())
}

/// The user closes the session, whoever holds it. The page asks for confirmation first.
#[tauri::command]
pub async fn session_disconnect(services: State<'_, Arc<Services>>, manager: State<'_, Manager>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let address = r.ssh.list().into_iter().find(|i| i.name == name).map(|i| i.terminal);
    r.ssh.disconnect_by_user(&name, &services.user_label()).await.map_err(failed)?;
    // The view of the session, if the page had one open, goes with it (the terminal itself ended with the session).
    if let (Some(address), Ok(core)) = (address, manager.core_now()) {
        core.remove(&address);
    }
    emit(services.app(), rows_of(&r));
    Ok(())
}

#[derive(Serialize)]
pub struct Opened {
    /// The terminal's address, for `terminal_subscribe`, `terminal_input` and `terminal_close`.
    pub terminal: String,
    /// The size the session's terminal has; the view shows exactly that.
    pub cols: u16,
    pub rows: u16,
}

/// Makes the session's terminal available to the page as a terminal of the window (on the SSH layer's own attach).
/// What the page types in it reaches the session only while the user has paused it (`terminal_input`).
#[tauri::command]
pub fn session_view(services: State<'_, Arc<Services>>, manager: State<'_, Manager>, name: String) -> Result<Opened, ApiError> {
    let r = services.require()?;
    let info = r
        .ssh
        .list()
        .into_iter()
        .find(|i| i.name == name)
        .ok_or_else(|| ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no session '{name}'.") })))?;
    let core = manager.core_now()?;
    if core.term(&info.terminal).is_err() {
        let attached = r
            .ssh
            .terminal_handle(&name)
            .ok_or_else(|| ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no session '{name}'.") })))?;
        core.insert(info.terminal.clone(), Arc::new(Term::session_view(attached, info.id)));
    }
    let settings = r.ssh.settings();
    Ok(Opened { terminal: info.terminal, cols: settings.cols, rows: settings.rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_target_are_split_into_account_and_host() {
        assert_eq!(identity_parts("1000:tester@partnerit-sshd-test"), Some(("tester", "partnerit-sshd-test")));
        assert_eq!(identity_parts("0:root@host"), Some(("root", "host")));
        assert_eq!(identity_parts("garbage"), None);
        assert_eq!(target_parts("tester@127.0.0.1:2222"), ("tester", "127.0.0.1"));
        assert_eq!(target_parts("a@[::1]:22"), ("a", "[::1]"));
    }

    fn last(kind: &str, code: Option<i32>) -> partnerit_ssh::LastCommand {
        partnerit_ssh::LastCommand { kind: kind.into(), text: "uptime".into(), conversation: None, at_ms: 5, exit_code: code }
    }

    #[test]
    fn the_last_command_has_a_result_state() {
        assert_eq!(last_view(&last("run", Some(0)), false).state, "ok");
        assert_eq!(last_view(&last("run", Some(2)), false).state, "failed");
        assert_eq!(last_view(&last("run", None), true).state, "running");
        assert_eq!(last_view(&last("run", None), false).state, "sent");
        assert_eq!(last_view(&last("send_raw", None), true).state, "sent");
    }

    #[test]
    fn a_row_serialises_without_output_or_secrets() {
        let row = SessionRow {
            kind: "ssh",
            name: "ai-host".into(),
            target: "tester@127.0.0.1:2222".into(),
            host: "host".into(),
            systems: vec![],
            system_assigned: false,
            account: "tester".into(),
            phase: "ready",
            state: "READY",
            holder: Some(HolderView { kind: "agent", id: "ab12cd34".into(), cli: Some("claude"), terminal: Some("t1".into()) }),
            lease_left_secs: Some(100),
            paused: None,
            jobs: vec![JobView { id: "job-1".into(), command: "sleep 5".into(), state: "RUNNING".into(), started_ms: 1 }],
            last_command: Some(last_view(&last("run", Some(0)), false)),
        };
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["holder"]["cli"], "claude");
        assert_eq!(v["last_command"]["state"], "ok");
        assert!(v.get("output").is_none());
        assert_eq!(v["systems"], json!([]));
        assert!(v.get("system").is_none(), "the single `system` field is gone");
    }

    #[test]
    fn a_host_in_several_systems_lists_them_all_in_placement_order() {
        use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", "SHA256:fakeFingerprint1").unwrap();
        let Observation::New { host } = registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap() else {
            panic!("expected a new host")
        };
        assert!(system_names(&registry, &host.id).is_empty(), "a host in no system has none");
        assert!(system_names(&registry, "no-such-host").is_empty());
        let shop = registry.create_system("Shop", "shop", None, "alice.example").unwrap();
        let billing = registry.create_system("Billing", "billing", None, "alice.example").unwrap();
        registry.assign(&host.id, &billing.id).unwrap();
        registry.assign(&host.id, &shop.id).unwrap();
        assert_eq!(system_names(&registry, &host.id), ["Billing", "Shop"]);
        registry.unassign(&host.id, &billing.id).unwrap();
        assert_eq!(system_names(&registry, &host.id), ["Shop"]);
    }
}
