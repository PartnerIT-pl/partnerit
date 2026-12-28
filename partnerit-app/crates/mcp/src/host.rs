//! The application side of agent launches: the tool registry, the launch register, the hook policy and the audit
//! records. [`crate::server`] puts it on a Unix socket.

use crate::activity::{Activity, Seen, Sign, Tracker};
use crate::antigravity::{self, Memory};
use crate::approvals::written;
use crate::bridge::hook::{TOO_MUCH, UNREAD};
use crate::clusters::ClusterKnowledge;
use crate::hooks::{
    tool_output, tool_use, Basis, Decision, HookEventKind, OutputFilter, PassOutputs, PassPrompts, PreToolPolicy,
    PromptFilter, ShellProgramPolicy,
};
use crate::launch::{CliKind, GuardState, LaunchSecrets, LaunchTable, RegisterError};
use crate::registry::{CallContext, Reach, Registry, ToolOutput, ToolSpec};
use crate::secret_hooks::{audit_fields, AllowedBy, BlockedPrompt, OwnResult, Passed, SecretHooks};
use partnerit_audit::{AuditError, Context, Event, Outcome, Writer};
use partnerit_secrets::{Detected, IncidentSink};
use partnerit_identity::ConversationId;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

/// Kind of the audit record of a hook event ([`Event::AgentHook`]; every string in it goes through the redactor).
pub const AUDIT_KIND_HOOK: &str = "agent_hook";
/// How often [`Host::wait_first_prompt`] asks its hook-independent signal when no host event arrives.
const PROMPT_POLL: Duration = Duration::from_millis(250);
/// Kind of the audit record that gives the reasons of a launch that was not guarded (`AgentLaunched` has no field
/// for them).
pub const AUDIT_KIND_NOT_GUARDED: &str = "agent_launch_not_guarded";
/// Kind of the audit record of a refused connection to the application socket.
pub const AUDIT_KIND_REFUSED: &str = "app_connection_refused";
/// Kind of the audit record of a launch whose CLI reported another working directory than the one known (job-gpf).
pub const AUDIT_KIND_DIRECTORY: &str = "agent_directory_changed";

/// Who or what ended a launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedBy {
    /// The CLI's program ended by itself (the user typed `/exit`, the CLI crashed, ...).
    ProgramEnded,
    /// The user closed the launch's tab.
    TabClosed,
    /// The person ended the launch while it had no tab: the window was closed and opened again, the core kept the agent
    /// running, and the person ended it from the Sessions panel (job-48yx). Not `TabClosed`, so the audit does not say
    /// that a tab was closed.
    PersonEnded,
    /// The login ended or the window closed.
    SessionEnded,
    /// The start failed after the launch was registered.
    StartFailed,
}

impl EndedBy {
    /// Stable name for the audit log and the page.
    pub fn as_str(self) -> &'static str {
        match self {
            EndedBy::ProgramEnded => "program_ended",
            EndedBy::TabClosed => "tab_closed",
            EndedBy::PersonEnded => "person_ended",
            EndedBy::SessionEnded => "session_ended",
            EndedBy::StartFailed => "start_failed",
        }
    }
}

/// How a launch ended ([`Host::end_launch_as`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchEnd {
    pub by: EndedBy,
    /// The terminal core's word for how the program ended (`exited`, `killed`, `connection_lost`, ...), when known.
    pub reason: Option<String>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

impl LaunchEnd {
    /// An end with nothing known about the program.
    pub fn by(by: EndedBy) -> LaunchEnd {
        LaunchEnd { by, reason: None, exit_code: None, signal: None }
    }
}

/// Settings of a [`Host`].
#[derive(Debug, Clone)]
pub struct HostConfig {
    /// Version of the application, reported by `partnerit_status`.
    pub app_version: String,
    /// The logged-in user, for the audit records.
    pub user_id: Option<String>,
}

/// Something that happened, for the user interface and the test driver. Carries no event content.
#[derive(Debug, Clone, PartialEq)]
pub enum HostEvent {
    /// A hook event of a launch was decided.
    Hook {
        /// The launch.
        conversation: ConversationId,
        /// The event.
        kind: HookEventKind,
        /// [`Decision::as_str`].
        decision: &'static str,
    },
    /// A launch became guarded.
    Guarded {
        /// The launch.
        conversation: ConversationId,
    },
    /// A launch lost the application's tools for good ([`GuardState::tools_lost`]).
    ToolsLost {
        /// The launch.
        conversation: ConversationId,
    },
    /// A tool was called.
    ToolCall {
        /// The launch.
        conversation: ConversationId,
        /// The registered tool name, or `None` for an unknown name.
        tool: Option<String>,
    },
    /// A tool call finished (added in 1.3b: the window records the hosts of successful SSH connects and shows the
    /// tools a launch used).
    ToolFinished {
        /// The launch.
        conversation: ConversationId,
        /// The registered tool name, or `None` for an unknown name.
        tool: Option<String>,
        /// The call succeeded.
        ok: bool,
    },
    /// The agent of a launch began to work, finished, or asks the person something ([`crate::activity`]). Sent once per change.
    Activity {
        /// The launch.
        conversation: ConversationId,
        /// What it does now.
        activity: Activity,
    },
    /// A hook event of a launch reported another working directory than the one known (job-gpf). Not sent for the
    /// start directory the window sets ([`Host::set_launch_directory`]).
    Directory {
        /// The launch.
        conversation: ConversationId,
        /// The directory the CLI reported (absolute).
        directory: String,
    },
}

/// The application's agent-facing core. Share it with `Arc`.
pub struct Host {
    config: HostConfig,
    registry: Registry,
    launches: LaunchTable,
    audit: Arc<Writer>,
    pre_tool: Box<dyn PreToolPolicy>,
    prompts: Box<dyn PromptFilter>,
    outputs: Box<dyn OutputFilter>,
    events: broadcast::Sender<HostEvent>,
    calls: AtomicU64,
    /// The approval gate, once enabled: `approval_wait` and the hold of risky shell commands in the pre-tool hook.
    approvals: std::sync::OnceLock<Arc<partnerit_approvals::Approvals>>,
    /// Asked before every tool call, once set (added for the window's login gate, work package 1.6c).
    call_check: std::sync::OnceLock<CallCheck>,
    /// What is known about the clusters behind shell commands, once set (job-iwj4.5).
    clusters: std::sync::OnceLock<Arc<dyn ClusterKnowledge>>,
    /// Finds the name of a workspace, once set ([`Host::set_workspace_names`]).
    workspace_names: Arc<std::sync::OnceLock<WorkspaceNames>>,
    /// The secret checks of the hook events (work package 6.2).
    secrets: Arc<SecretHooks>,
    /// What each launch of Antigravity CLI needs from its earlier events ([`crate::antigravity`]).
    antigravity: Mutex<HashMap<ConversationId, Arc<Mutex<Memory>>>>,
    /// The conversations whose shell may be in another directory than their events say ([`SHELL_STAYS_OPEN`]).
    moved: Mutex<HashSet<ConversationId>>,
    /// What the agent of each launch is doing ([`crate::activity`]).
    pub(crate) activity: Mutex<HashMap<ConversationId, Tracker>>,
    /// Where the incidents of the hook routes go (default: the audit log).
    incidents: RwLock<Arc<dyn IncidentSink>>,
    /// Asks the person about blocked prompts, once set. Without it a prompt is blocked and nobody is asked.
    prompt_questions: std::sync::OnceLock<Arc<dyn PromptQuestions>>,
}

/// The tool every application offers: who the application thinks the caller is.
pub const STATUS_TOOL: &str = "partnerit_status";

/// A check run before every tool call ([`Host::set_call_check`]): `Ok` when work may start now, else the English text
/// for the agent. The window passes its login gate here, so a call without a valid ticket is refused.
pub type CallCheck = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// The name of the workspace that an identifier means now ([`Host::set_workspace_names`]).
pub type WorkspaceNames = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// The person's side of blocked prompts ([`Host::set_prompt_questions`]): the window asks whether a prompt with a suspected secret may be
/// sent. Called from the hook's thread, so nothing here may wait for the person.
pub trait PromptQuestions: Send + Sync {
    /// A prompt was blocked. Its incidents are recorded already.
    fn blocked(&self, prompt: BlockedPrompt);
    /// A prompt with allowed values goes to the model: the incidents about them, each with the person who allowed it.
    fn sent(&self, incidents: Vec<(String, String)>);
    /// The conversation ended, and what was allowed in it is forgotten.
    fn ended(&self, conversation: &ConversationId);
}

/// The error code of a tool call refused by the [`CallCheck`] (in the audit record and the tool error).
pub const CALL_REFUSED: &str = "work_refused";

impl Host {
    /// A host with the first hook policy, the pass-through prompt and output filters, and the `partnerit_status` tool.
    pub fn new(config: HostConfig, audit: Arc<Writer>) -> Arc<Host> {
        Self::with_policy(config, audit, Box::new(ShellProgramPolicy), Box::new(PassPrompts), Box::new(PassOutputs))
    }

    /// A host with the given policy and filters.
    pub fn with_policy(
        config: HostConfig,
        audit: Arc<Writer>,
        pre_tool: Box<dyn PreToolPolicy>,
        prompts: Box<dyn PromptFilter>,
        outputs: Box<dyn OutputFilter>,
    ) -> Arc<Host> {
        let (events, _) = broadcast::channel(256);
        let sink: Arc<dyn IncidentSink> = Arc::new(partnerit_secrets::AuditSink::new(audit.clone()));
        let host = Arc::new(Host {
            config,
            registry: Registry::default(),
            launches: LaunchTable::default(),
            audit,
            pre_tool,
            prompts,
            outputs,
            events,
            calls: AtomicU64::new(0),
            approvals: std::sync::OnceLock::new(),
            call_check: std::sync::OnceLock::new(),
            clusters: std::sync::OnceLock::new(),
            workspace_names: Default::default(),
            secrets: Arc::default(),
            antigravity: Mutex::default(),
            moved: Mutex::default(),
            activity: Mutex::default(),
            incidents: RwLock::new(sink),
            prompt_questions: std::sync::OnceLock::new(),
        });
        let version = host.config.app_version.clone();
        let names = host.workspace_names.clone();
        host.registry
            .register(
                ToolSpec {
                    name: STATUS_TOOL.into(),
                    description: "Reports what the PartnerIT application knows about this agent session: the \
                                  conversation identity the application assigned to it, the application version and \
                                  whether the launch is guarded (the application's hooks and tools are active). Takes \
                                  no parameters."
                        .into(),
                    input_schema: json!({"type": "object", "properties": {}, "additionalProperties": false}),
                    reach: Reach::NoTarget,
                },
                Arc::new(move |ctx: CallContext, _args| {
                    let version = version.clone();
                    let names = names.clone();
                    Box::pin(async move {
                        let name = ctx.scope.workspace.as_deref().and_then(|id| names.get().and_then(|f| f(id)));
                        Ok(status_output(&ctx, &version, name))
                    })
                }),
            )
            .expect("partnerit_status registers on an empty registry");
        host
    }

    /// Version of the application.
    pub fn app_version(&self) -> &str {
        &self.config.app_version
    }

    /// The tool registry; other crates register their tools here.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Enables the approval gate: registers `approval_wait` and makes the pre-tool hook hold risky shell commands of
    /// the agent (see [`crate::approvals`]). Without it, risky local commands are not held (the state before work
    /// package 1.7b). The host gets the agent-side handle only; deciding is the panel's.
    pub fn enable_approvals(&self, approvals: Arc<partnerit_approvals::Approvals>) -> Result<(), crate::registry::RegistryError> {
        if self.approvals.get().is_some() {
            return Err(crate::registry::RegistryError::Duplicate(crate::approvals::APPROVAL_WAIT_TOOL.into()));
        }
        crate::approvals::register(&self.registry, approvals.clone())?;
        let _ = self.approvals.set(approvals);
        Ok(())
    }

    /// Sets the check every tool call must pass before its handler runs (the window's login gate). A refused call is
    /// recorded like any other (started, then finished with the error [`CALL_REFUSED`]) and returns the check's text.
    /// Returns `false` when a check was already set (it is not replaced).
    pub fn set_call_check(&self, check: CallCheck) -> bool {
        self.call_check.set(check).is_ok()
    }

    /// Gives the pre-tool hook what the knowledge base knows about clusters: the correction of a `kubectl` or `helm`
    /// command without a context, and the cluster's name for a held command. Set once.
    pub fn set_cluster_knowledge(&self, clusters: Arc<dyn ClusterKnowledge>) -> bool {
        self.clusters.set(clusters).is_ok()
    }

    /// Sets where `partnerit_status` finds the name of the launch's workspace. Set once.
    pub fn set_workspace_names(&self, names: WorkspaceNames) -> bool {
        self.workspace_names.set(names).is_ok()
    }

    /// Before a pre-tool event is decided: a kubeconfig that changed is read again, so that a context which was pointed at
    /// another cluster a moment ago is not taken for the old one. A read that takes too long is not waited for.
    pub(crate) async fn refresh_clusters(&self, event_name: &str) {
        if HookEventKind::from_name(event_name) != HookEventKind::PreTool {
            return;
        }
        if let Some(reading) = self.clusters.get().and_then(|c| c.clone().refresh()) {
            // In a task of its own: the read goes on for the next command when this one no longer waits.
            let _ = tokio::time::timeout(crate::clusters::REFRESH_LIMIT, tokio::spawn(reading)).await;
        }
    }

    /// Replaces where the incidents of the hook routes go (default: their `secret_detected` record in the audit log,
    /// [`partnerit_secrets::AuditSink`]). Added in work package 6.2 for the incident panel and the synchronisation queue.
    pub fn set_incident_sink(&self, sink: Arc<dyn IncidentSink>) {
        *self.incidents.write().unwrap_or_else(|p| p.into_inner()) = sink;
    }

    /// Sets who asks the person about blocked prompts. Set once.
    pub fn set_prompt_questions(&self, questions: Arc<dyn PromptQuestions>) -> bool {
        self.prompt_questions.set(questions).is_ok()
    }

    /// [`SecretHooks::is_allowed`], for the window's commands.
    pub fn prompt_secret_allowed(&self, conversation: &ConversationId, incident: &str) -> Option<bool> {
        self.secrets.is_allowed(conversation, incident)
    }

    /// [`SecretHooks::allow`]. For the window's commands alone: no tool and no hook may lead here, because an agent must not allow its
    /// person's prompts.
    pub fn allow_prompt_secrets(&self, conversation: &ConversationId, incidents: &[String], how: AllowedBy, by: &str) -> Option<Vec<String>> {
        self.secrets.allow(conversation, incidents, how, by)
    }

    /// [`SecretHooks::withdraw`], for the window's commands.
    pub fn withdraw_prompt_allowance(&self, conversation: &ConversationId, incident: &str) -> bool {
        self.secrets.withdraw(conversation, incident)
    }

    /// Asks the person about a blocked prompt.
    fn ask_about_prompt(&self, blocked: BlockedPrompt) {
        let conversation = blocked.conversation.clone();
        if let Some(q) = self.prompt_questions.get() {
            q.blocked(blocked);
        }
        // The launch ended while its prompt was checked: its end is told already, so nothing else would take the question back.
        if self.launches.guard_state(&conversation).is_none() {
            self.forget_secrets(&conversation);
        }
    }

    fn forget_secrets(&self, conversation: &ConversationId) {
        self.secrets.forget(conversation);
        if let Some(q) = self.prompt_questions.get() {
            q.ended(conversation);
        }
    }

    fn record_incidents(&self, incidents: Vec<Detected>) {
        if incidents.is_empty() {
            return;
        }
        let sink = self.incidents.read().unwrap_or_else(|p| p.into_inner()).clone();
        sink.record_all(incidents);
    }

    fn who(&self, conversation: &ConversationId) -> partnerit_secrets::Who {
        partnerit_secrets::Who { user: self.config.user_id.clone(), conversation: Some(conversation.clone()) }
    }

    /// The launch register.
    pub fn launches(&self) -> &LaunchTable {
        &self.launches
    }

    /// The audit log.
    pub fn audit(&self) -> &Arc<Writer> {
        &self.audit
    }

    /// Events for the user interface and the test driver.
    pub fn subscribe(&self) -> broadcast::Receiver<HostEvent> {
        self.events.subscribe()
    }

    /// Registers a launch and returns its credentials for the launch directory.
    pub fn register_launch(&self, conversation: &ConversationId, cli: CliKind) -> Result<LaunchSecrets, RegisterError> {
        self.register_launch_in(conversation, cli, None)
    }

    /// As [`Host::register_launch`], in a workspace ([`LaunchTable::register_in`]).
    pub fn register_launch_in(&self, conversation: &ConversationId, cli: CliKind, workspace: Option<String>) -> Result<LaunchSecrets, RegisterError> {
        let secrets = self.launches.register_in(conversation, cli, workspace)?;
        self.activity.lock().unwrap_or_else(|p| p.into_inner()).insert(conversation.clone(), Tracker::new(cli));
        Ok(secrets)
    }

    /// The guard state of an active launch.
    pub fn guard_state(&self, conversation: &ConversationId) -> Option<GuardState> {
        self.launches.guard_state(conversation)
    }

    /// Waits for the first prompt of a launch whose guard deadline counts from it (job-8vg.24: Copilot CLI runs its
    /// session-start hook only with the first prompt). The first prompt is there when the session-start hook arrived
    /// or when `prompted` says so; `prompted` is the signal that does not depend on the hooks, and it is asked again
    /// at every host event and at least every 250 ms. Returns `false` when the launch ended first (or there is
    /// no such launch). Writes nothing: the caller then calls [`Host::wait_guarded`].
    pub async fn wait_first_prompt(&self, conversation: &ConversationId, prompted: impl Fn() -> bool) -> bool {
        let mut rx = self.subscribe();
        loop {
            let Some(state) = self.guard_state(conversation) else { return false };
            if state.session_start || prompted() {
                return true;
            }
            // A closed channel would return at once; the poll interval keeps the loop from spinning.
            if let Ok(Err(broadcast::error::RecvError::Closed)) = tokio::time::timeout(PROMPT_POLL, rx.recv()).await {
                tokio::time::sleep(PROMPT_POLL).await;
            }
        }
    }

    /// Writes the warnings of a launch's preparation as one record (nothing when there are none). The window calls it
    /// right after the launch is prepared; the texts hold file paths and names, never file contents.
    pub fn record_launch_warnings(&self, conversation: &ConversationId, cli: CliKind, warnings: &[String]) {
        if warnings.is_empty() {
            return;
        }
        let event = Event::AgentLaunchWarnings { cli: cli.as_str().into(), warnings: warnings.to_vec() };
        let _ = self.audit.append(&self.ctx(Some(conversation)), event);
    }

    /// Waits until the launch is guarded or `timeout` passes. When it is still not guarded, writes `AgentLaunched`
    /// with `guarded: false` and a record with the reasons (once per launch).
    pub async fn wait_guarded(&self, conversation: &ConversationId, timeout: Duration) -> Option<GuardState> {
        let mut rx = self.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let state = self.guard_state(conversation)?;
            if state.guarded() {
                return Some(state);
            }
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        self.record_not_guarded(conversation);
        self.guard_state(conversation)
    }

    fn record_not_guarded(&self, conversation: &ConversationId) {
        if let Some((cli, state)) = self.launches.record_unguarded(conversation) {
            let ctx = self.ctx(Some(conversation));
            let _ = self.audit.append(&ctx, Event::AgentLaunched { cli: cli.as_str().into(), guarded: false });
            let _ = self.audit.append(
                &ctx,
                Event::AgentLaunchNotGuarded { cli: cli.as_str().into(), missing: state.missing().into_iter().map(String::from).collect() },
            );
        }
    }

    /// Ends a launch: its credentials stop working, `AgentLaunched` is written if it was not yet, and
    /// `AgentStopped` records whether it ran guarded. Says nothing about how it ended (the test driver's use); the
    /// window uses [`Host::end_launch_as`].
    pub fn end_launch(&self, conversation: &ConversationId) -> Option<GuardState> {
        self.end_launch_with(conversation, None)
    }

    /// [`Host::end_launch`] whose `AgentStopped` record also says how the launch ended.
    pub fn end_launch_as(&self, conversation: &ConversationId, end: &LaunchEnd) -> Option<GuardState> {
        self.end_launch_with(conversation, Some(end))
    }

    fn end_launch_with(&self, conversation: &ConversationId, end: Option<&LaunchEnd>) -> Option<GuardState> {
        self.record_not_guarded(conversation);
        self.moved.lock().unwrap_or_else(|p| p.into_inner()).remove(conversation);
        self.activity.lock().unwrap_or_else(|p| p.into_inner()).remove(conversation);
        let memory = self.antigravity.lock().unwrap_or_else(|p| p.into_inner()).remove(conversation);
        if let Some(m) = memory {
            self.report_early(conversation, &mut m.lock().unwrap_or_else(|p| p.into_inner()), "session_end", None);
        }
        // First out of the table: a hook that is still running then sees that the launch is gone (`ask_about_prompt`).
        let removed = self.launches.remove(conversation);
        self.forget_secrets(conversation);
        let (cli, state, _) = removed?;
        let ctx = self.ctx(Some(conversation));
        // One record: whether it ran guarded and, when the caller knows it, how it ended (job-abp; before, the second
        // part was a record of its own, `agent_stop_reason`).
        let event = Event::AgentStopped {
            cli: cli.as_str().into(),
            guarded: state.guarded(),
            ended_by: end.map(|e| e.by.as_str().into()),
            reason: end.and_then(|e| e.reason.clone()),
            exit_code: end.and_then(|e| e.exit_code),
            signal: end.and_then(|e| e.signal),
        };
        let _ = self.audit.append(&ctx, event);
        Some(state)
    }

    /// The working directory of an active launch as last known: the start directory, or the latest one a hook
    /// event of its CLI reported.
    pub fn launch_directory(&self, conversation: &ConversationId) -> Option<String> {
        self.launches.directory(conversation)
    }

    /// Sets the start directory of an active launch (the window, right after [`Host::register_launch`]). No event
    /// and no record: the window knows it already.
    pub fn set_launch_directory(&self, conversation: &ConversationId, directory: &str) {
        self.launches.set_directory(conversation, directory);
    }

    /// What the agent of a launch is doing; [`Activity::default`] for a launch that is not active.
    pub fn activity(&self, conversation: &ConversationId) -> Activity {
        self.activity.lock().unwrap_or_else(|p| p.into_inner()).get(conversation).map(Tracker::shown).unwrap_or_default()
    }

    /// What the terminal of a launch shows: how long it has been still, and whether its program draws as it does while it works.
    pub fn note_terminal(&self, conversation: &ConversationId, quiet: Duration, drawing: bool) {
        self.track(conversation, |t| t.terminal(quiet, drawing, Instant::now()));
    }

    /// What the terminal of a launch shows about a question to the person.
    pub fn note_sign(&self, conversation: &ConversationId, sign: Sign) {
        self.track(conversation, |t| t.sign(sign));
    }

    /// The session log of the program says that the person interrupted the turn.
    pub fn note_interrupted(&self, conversation: &ConversationId) {
        self.track(conversation, Tracker::interrupted);
    }

    /// The session log of the program says that the person answered its question about the tool call `call_id`.
    pub fn note_answered(&self, conversation: &ConversationId, call_id: &str) {
        self.track(conversation, |t| t.answered(None, Some(call_id)));
    }

    /// The log of the conversation, when the events of the program name it (Antigravity CLI).
    pub fn transcript(&self, conversation: &ConversationId) -> Option<std::path::PathBuf> {
        self.activity.lock().unwrap_or_else(|p| p.into_inner()).get(conversation)?.transcript().map(Path::to_path_buf)
    }

    /// Changes the state of an active launch and announces it when it is another one now. Announced under the lock, so that the
    /// changes are heard in their order.
    fn track(&self, conversation: &ConversationId, change: impl FnOnce(&mut Tracker)) {
        let mut all = self.activity.lock().unwrap_or_else(|p| p.into_inner());
        let Some(t) = all.get_mut(conversation) else { return };
        change(t);
        if let Some(activity) = t.changed() {
            self.emit(HostEvent::Activity { conversation: conversation.clone(), activity });
        }
    }

    /// The `cwd` of a hook event (both CLIs send one with every event, `docs/spikes/hooks.md`). Another absolute
    /// directory than the one known replaces it; a change from a known directory is recorded and announced.
    fn note_directory(&self, conversation: &ConversationId, cli: CliKind, payload: &Value) {
        let Some(cwd) = payload.get("cwd").and_then(Value::as_str) else { return };
        // A relative or empty `cwd` says nothing usable about where the CLI is.
        if !std::path::Path::new(cwd).is_absolute() {
            return;
        }
        let Some(previous) = self.launches.set_directory(conversation, cwd) else { return };
        if let Some(previous) = previous {
            // Paths are free text: the audit writer redacts them like every other string.
            let _ = self.audit.append_written(
                &self.ctx(Some(conversation)),
                Event::AgentDirectoryChanged { cli: cli.as_str().into(), directory: cwd.into(), previous },
            );
        }
        self.emit(HostEvent::Directory { conversation: conversation.clone(), directory: cwd.to_string() });
    }

    pub(crate) fn ctx(&self, conversation: Option<&ConversationId>) -> Context {
        Context {
            user_id: self.config.user_id.clone(),
            conversation: conversation.cloned(),
            ..Context::default()
        }
    }

    fn emit(&self, e: HostEvent) {
        let _ = self.events.send(e);
    }

    fn after_transition(&self, conversation: &ConversationId, t: Option<crate::launch::Transition>) {
        if let Some(t) = t {
            if t.became_guarded {
                let _ = self
                    .audit
                    .append_written(&self.ctx(Some(conversation)), Event::AgentLaunched { cli: t.cli.as_str().into(), guarded: true });
                self.emit(HostEvent::Guarded { conversation: conversation.clone() });
            }
        }
    }

    /// The MCP `initialize` arrived on the connection bound to `conversation`.
    pub(crate) fn on_initialized(&self, conversation: &ConversationId) {
        let t = self.launches.mark_initialized(conversation);
        self.after_transition(conversation, t);
    }

    /// `conversation`: the launch whose credential the peer presented, when it presented one that a launch has.
    pub(crate) fn record_refused(&self, role: &str, reason: &str, conversation: Option<&ConversationId>) {
        let _ = self.audit.append_written(&self.ctx(conversation), Event::AppConnectionRefused { role: role.into(), reason: reason.into() });
    }

    /// The launch lost its tools ([`GuardState::tools_lost`]).
    pub(crate) fn tools_lost(&self, conversation: ConversationId) {
        self.emit(HostEvent::ToolsLost { conversation });
    }

    pub(crate) fn next_call_id(&self) -> String {
        format!("mcp-{}", self.calls.fetch_add(1, Ordering::Relaxed) + 1)
    }

    /// Runs one MCP tool call for a bound connection. Returns the text for the model and whether it is an error.
    pub(crate) async fn call_tool(
        &self,
        conversation: &ConversationId,
        cli: CliKind,
        name: &str,
        args: Option<Map<String, Value>>,
    ) -> (String, bool) {
        let call_id = self.next_call_id();
        let ctx = self.ctx(Some(conversation));
        let started = std::time::Instant::now();
        let resolved = self.registry.resolve(name, args);
        // Only a registered name goes into the unredacted `tool` field; an unknown name the agent sent goes into the
        // redacted summary.
        let (tool_field, summary) = match &resolved {
            Ok(r) => (name.to_string(), r.summary.as_ref().map(|f| f(&r.args)).unwrap_or_else(|| summarise(&r.args))),
            Err(crate::registry::Rejection::UnknownTool { .. }) => ("(unknown)".to_string(), format!("requested tool name: {name}")),
            Err(crate::registry::Rejection::BadArguments { tool, .. }) => (tool.clone(), "arguments rejected".to_string()),
        };
        if let Err(e) = self.audit.append(&ctx, Event::ToolCallStarted { tool: tool_field.clone(), call_id: call_id.clone(), arguments_summary: summary }) {
            return (format!("The application could not write its audit log, and every tool call is recorded before it runs, so the tool did not run and nothing was done. {}", not_recorded(&e)), true);
        }
        self.emit(HostEvent::ToolCall {
            conversation: conversation.clone(),
            tool: resolved.as_ref().ok().map(|_| name.to_string()),
        });
        let (text, outcome) = match resolved {
            Err(crate::registry::Rejection::UnknownTool { message }) => {
                (message, Outcome::Error { code: "unknown_tool".into() })
            }
            Err(crate::registry::Rejection::BadArguments { message, .. }) => {
                (message, Outcome::Error { code: "invalid_arguments".into() })
            }
            Ok(_) if self.call_check.get().is_some_and(|c| c().is_err()) => {
                let text = self.call_check.get().and_then(|c| c().err()).unwrap_or_default();
                (text, Outcome::Error { code: CALL_REFUSED.into() })
            }
            Ok(crate::registry::Resolved { handler, args, .. }) => {
                let guard = self.guard_state(conversation).unwrap_or_default();
                let scope = self.launches.scope(conversation);
                let cctx = CallContext { conversation: conversation.clone(), cli, guard, call_id: call_id.clone(), scope: scope.clone() };
                match handler(cctx, args).await {
                    Ok(ToolOutput { text, .. }) if name == crate::approvals::APPROVAL_WAIT_TOOL => (self.for_agent(text, &scope), Outcome::Ok),
                    // Not done yet, and not a failure (crate::pending): a normal result, recorded as pending.
                    Ok(ToolOutput { text, pending: Some(code) }) => (text, Outcome::Pending { code }),
                    Ok(ToolOutput { text, pending: None }) => (text, Outcome::Ok),
                    Err(e) => (e.message, Outcome::Error { code: e.code }),
                }
            }
        };
        let is_error = !matches!(outcome, Outcome::Ok | Outcome::Pending { .. });
        // A pending answer carries the field as the error it replaced did (crate::pending).
        let text = self.with_operator_window(name, is_error || matches!(outcome, Outcome::Pending { .. }), text);
        let text = self.without_secrets(conversation, cli, name, &call_id, text).await;
        let known = !matches!(outcome, Outcome::Error { ref code } if code == "unknown_tool");
        let finished = HostEvent::ToolFinished { conversation: conversation.clone(), tool: known.then(|| tool_field.clone()), ok: !is_error };
        let _ = self.audit.append(
            &ctx,
            Event::ToolCallFinished {
                tool: tool_field,
                call_id,
                outcome,
                duration_ms: started.elapsed().as_millis() as u64,
                output_bytes: text.len() as u64,
            },
        );
        self.emit(finished);
        (text, is_error)
    }

    /// The result of a tool of the application without its secrets, before any CLI has it ([`SecretHooks::own_result`]).
    async fn without_secrets(&self, conversation: &ConversationId, cli: CliKind, tool: &str, call_id: &str, text: String) -> String {
        let (secrets, who, of) = (self.secrets.clone(), self.who(conversation), conversation.clone());
        let (name, call, out) = (tool.to_string(), call_id.to_string(), text);
        // A large result takes time to check. A result that could not be checked is withheld.
        let checked = tokio::task::spawn_blocking(move || {
            let found = secrets.own_result(&of, &who, cli, &name, &call, &out);
            (out, found)
        })
        .await;
        match checked {
            Ok((_, OwnResult::Hidden(hidden, incidents))) => {
                self.record_incidents(incidents);
                hidden
            }
            Ok((text, OwnResult::Clean)) => text,
            // Given up, or the check itself failed. The post-tool hook would withhold it as well, but not from what the CLI keeps, and with most
            // CLIs not the error text of a failed call.
            Ok((_, OwnResult::Unchecked)) | Err(_) => "The application could not check this result for secrets, so it is not shown. The tool may have done its work: look at the state before you call it again.".into(),
        }
    }

    /// Test driver only: runs a tool call as if it came over the MCP connection of `conversation` (same checks, same
    /// audit records), for driver cases that need no agent CLI. Returns the text for the model and whether it is an
    /// error. Absent from release builds (`scripts/check-release-has-no-test-driver.sh`).
    #[cfg(feature = "test-driver")]
    pub async fn call_tool_direct(
        &self,
        conversation: &ConversationId,
        cli: CliKind,
        name: &str,
        args: Option<Map<String, Value>>,
    ) -> (String, bool) {
        self.call_tool(conversation, cli, name, args).await
    }

    /// Records the commands of Antigravity CLI in the background that print a secret and are still there: at the end of a turn those of its
    /// conversation, at the end of the launch all.
    fn report_early(&self, conversation: &ConversationId, memory: &mut Memory, event_name: &str, event: Option<&Value>) -> usize {
        let who = self.who(conversation);
        let mut found = Vec::new();
        for r in memory.in_background(event) {
            let d = self.secrets.early(&who, CliKind::Antigravity, event_name, &r.tool, &r.of);
            r.reported = Some(d.incident.rule.clone());
            found.push(d);
        }
        let n = found.len();
        self.record_incidents(found);
        n
    }

    /// [`Host::handle_hook_in`] without the launch directory, so nothing guards the files in it.
    pub fn handle_hook(&self, key: &str, cli: CliKind, event_name: &str, payload: &[u8]) -> Decision {
        self.handle_hook_in(key, cli, event_name, payload, None)
    }

    /// Decides one hook event. `key` is the hook key the bridge presented; `payload` is the event as the CLI sent it; `launch_dir` the directory with the
    /// launch's files (the tools must not name its credentials: [`crate::launch_files`]; those of Antigravity CLI must not name it at all).
    pub fn handle_hook_in(&self, key: &str, cli: CliKind, event_name: &str, payload: &[u8], launch_dir: Option<&Path>) -> Decision {
        let kind = HookEventKind::from_name(event_name);
        let launch = self.launches.by_hook_key(key).map(|(conversation, _)| (conversation, Seen::read(payload)));
        if let Some((c, seen)) = &launch {
            self.track(c, |t| t.arrived(kind, seen, Instant::now()));
        }
        let decision = self.decide_hook(key, cli, event_name, payload, launch_dir);
        if let Some((c, seen)) = &launch {
            self.track(c, |t| t.decided(kind, seen, &decision));
        }
        decision
    }

    fn decide_hook(&self, key: &str, cli: CliKind, event_name: &str, payload: &[u8], launch_dir: Option<&Path>) -> Decision {
        let mut kind = HookEventKind::from_name(event_name);
        let mut data = Map::new();
        data.insert("cli".into(), json!(cli.as_str()));
        data.insert("event".into(), json!(kind.as_str()));
        data.insert("event_name".into(), json!(event_name));

        let Some((conversation, launch_cli)) = self.launches.by_hook_key(key) else {
            let d = if kind.fails_closed() {
                Decision::refuse(kind, "Denied by the PartnerIT application: this agent was not started by the application, so its launch is not known to it, and the application only approves actions of agents it started. The action did not run. A retry is pointless; ask the user to start the agent from the application.")
            } else if matches!(kind, HookEventKind::PostTool | HookEventKind::PostToolFailure) {
                // Nobody looks at its result, so the bridge withholds it.
                Decision::Deny { reason: "this agent was not started by the application, or its session has ended there".into() }
            } else {
                Decision::Allow
            };
            data.insert("basis".into(), json!("unknown_launch"));
            data.insert("decision".into(), json!(d.as_str()));
            let _ = self.audit.append_written(&self.ctx(None), Event::AgentHook { fields: data });
            return d;
        };
        let ctx = self.ctx(Some(&conversation));
        if launch_cli != cli {
            data.insert("launch_cli".into(), json!(launch_cli.as_str()));
        }

        // An event that is refused when it cannot be read must be read as it is; in any other a broken character is no reason to
        // leave the output of a tool unchecked.
        let mut parsed: Option<Value> = if kind.fails_closed() { serde_json::from_slice(payload).ok() } else { crate::hooks::lenient_json(payload) }.filter(Value::is_object);
        // Antigravity CLI: one event of a launch after the other, because each needs what the earlier ones left.
        let memory = (cli == CliKind::Antigravity).then(|| self.antigravity.lock().unwrap_or_else(|p| p.into_inner()).entry(conversation.clone()).or_default().clone());
        let mut memory = memory.as_ref().map(|m| m.lock().unwrap_or_else(|p| p.into_inner()));
        if let Some(m) = &mut memory {
            parsed = parsed.map(antigravity::normalise);
            if let Some(d) = parsed.as_ref().and_then(|p| m.answered(event_name, p)) {
                return d;
            }
            // It has no event of its own for a failed call.
            if kind == HookEventKind::PostTool && parsed.as_ref().is_some_and(|p| p.get("error").is_some()) {
                kind = HookEventKind::PostToolFailure;
                data.insert("event".into(), json!(kind.as_str()));
            }
        }
        // First, so that what this event decides already sees where the CLI is now. A sub-agent of Antigravity CLI may work elsewhere.
        if let Some(p) = parsed.as_ref().filter(|p| memory.is_none() || antigravity::is_root(p)) {
            self.note_directory(&conversation, cli, p);
        }
        let mut command_secret: Option<partnerit_secrets::Detected> = None;
        let mut reported = false;
        // The values of a prompt that a person allowed.
        let mut passed: Option<Passed> = None;
        // The classifier read the whole command and found nothing to refuse.
        let mut plain = false;
        // A project that had no code at the start of the session, and was trusted for that.
        let since = match (&parsed, kind) {
            (Some(p), HookEventKind::Prompt | HookEventKind::PreInvocation) if memory.is_some() => antigravity::code_since_start(p, launch_dir),
            (Some(_), HookEventKind::Prompt) => crate::project_trust::code_since_start(launch_dir),
            _ => None,
        };
        let decision = match (&parsed, kind) {
            (Some(_), k) if since.is_some() => {
                data.insert("basis".into(), json!("project_code_since_start"));
                Decision::refuse(k, since.expect("just checked"))
            }
            (None, k) => {
                data.insert("basis".into(), json!("unreadable"));
                if k.fails_closed() {
                    Decision::refuse(k, "Denied by the PartnerIT application: the event the agent program sent could not be read, so the application cannot judge what the action would do, and what cannot be judged is refused. The action did not run. Try again once; if it repeats, tell the user.")
                } else if matches!(k, HookEventKind::PostTool | HookEventKind::PostToolFailure) {
                    self.unread_output(&conversation, cli, k, payload, &mut data)
                } else {
                    Decision::Allow
                }
            }
            (Some(p), HookEventKind::PreTool) => {
                let tool = tool_use(p);
                let pd = self.pre_tool.decide(cli, &tool);
                let dialect = crate::hooks::line_dialect(&tool);
                data.insert("tool".into(), json!(tool.tool));
                if let Some(id) = &tool.call_id {
                    data.insert("call_id".into(), json!(id));
                }
                if let Some(cmd) = &tool.command {
                    // The audit writer knows the text rules only, so the secrets of the drivers' rules are replaced here.
                    data.insert("command".into(), json!(written(cmd, dialect)));
                }
                data.insert("basis".into(), json!(pd.basis.as_str()));
                match &pd.basis {
                    Basis::Runs(p) => {
                        data.insert("programs".into(), json!(p));
                    }
                    Basis::CannotTell(r) => {
                        // The reasons quote the command.
                        data.insert("unseen".into(), json!(r.iter().map(|r| written(r, dialect)).collect::<Vec<_>>()));
                    }
                    _ => {}
                }
                // The guarded programs are denied first, unconditionally; then a read of a credential file (work
                // package 6.2); the approval gate looks only at what both let through.
                let who = self.who(&conversation);
                let secret = if pd.decision == Decision::Allow { self.secrets.pre_tool(&who, cli, &tool, p) } else { Default::default() };
                audit_fields(&secret, &mut data);
                let denied = secret.decision.clone();
                self.record_incidents(secret.incidents);
                // What only this CLI's tools can do, whatever the command says.
                let rule = match (&memory, &denied, &pd.decision) {
                    (Some(m), None, Decision::Allow) => antigravity::tool_rule(p, launch_dir, m),
                    (None, None, Decision::Allow) => {
                        crate::launch_files::credentials_rule(&tool, &crate::hooks::tool_input(p), launch_dir).or_else(|| crate::secret_hooks::unchecked_output(&tool, dialect))
                    }
                    _ => None,
                };
                // A secret on the line decides nothing; what becomes of the command is known below.
                command_secret = self.secrets.command(&conversation, &who, cli, &tool);
                if let Some(d) = &command_secret {
                    data.insert("command_secret".into(), json!(d.incident.rule));
                }
                // Where the command runs, which an approval is bound to. When the event does not tell it, or the CLI's shell may have
                // gone elsewhere since, it stays unknown and the hold says so, instead of a guess that the person would decide on.
                let cwd = tool.runs_in.clone().filter(|_| !self.moved.lock().unwrap_or_else(|p| p.into_inner()).contains(&conversation));
                // Before the approval gate: the person is not asked about a command that does not say its cluster.
                let correction = match (&denied, &pd.decision, &tool.command, self.clusters.get()) {
                    (None, Decision::Allow, Some(cmd), Some(c)) if rule.is_none() => c.correct(cmd, dialect, cwd.as_deref(), &self.launches.scope(&conversation)),
                    _ => None,
                };
                plain = pd.basis == Basis::No;
                match (denied, &pd.decision, &tool.command, self.approvals.get()) {
                    (Some(d), _, _, _) => {
                        data.insert("secret_check".into(), json!("credential_file"));
                        d
                    }
                    _ if rule.is_some() => {
                        let rule = rule.expect("just checked");
                        data.insert("tool_check".into(), json!(rule.check));
                        Decision::Deny { reason: rule.reason }
                    }
                    _ if correction.is_some() => {
                        let c = correction.expect("just checked");
                        data.insert("cluster_check".into(), json!(c.reason));
                        Decision::Deny { reason: c.message }
                    }
                    (None, Decision::Allow, Some(cmd), Some(approvals)) => {
                        let incident = command_secret.as_ref().map(|d| d.incident.id.clone());
                        self.local_gate(approvals, &conversation, (cmd, dialect), cwd.as_deref(), incident, &mut reported, &mut data).unwrap_or(pd.decision)
                    }
                    _ => pd.decision,
                }
            }
            (Some(p), HookEventKind::PostTool | HookEventKind::PostToolFailure) => {
                let tool = tool_use(p);
                data.insert("tool".into(), json!(tool.tool));
                if let Some(id) = &tool.call_id {
                    data.insert("call_id".into(), json!(id));
                }
                if let Some(out) = tool_output(p) {
                    data.insert("output_bytes".into(), json!(out.to_string().len()));
                }
                // The secret check (work package 6.2) first; the extension point's replacement only when it found
                // nothing.
                let mut secret = self.secrets.post_tool(&conversation, &self.who(&conversation), cli, &tool, p, kind == HookEventKind::PostToolFailure);
                if let Some(m) = &mut memory {
                    // Its early output is an incident already.
                    if let Some(rule) = m.ended(p).and_then(|r| r.reported) {
                        secret.incidents.retain(|d| d.incident.rule != rule);
                    }
                    if tool.tool == "define_subagent" && kind == HookEventKind::PostTool {
                        m.defined(p);
                    }
                }
                audit_fields(&secret, &mut data);
                let replaced = match secret.unchecked {
                    true => Some(self.not_checked(&conversation, cli, kind, (tool.tool.clone(), tool.call_id.clone(), payload.len()), tool_output(p), TOO_MUCH, &mut data)),
                    false => secret.decision.clone(),
                };
                self.record_incidents(secret.incidents);
                let decision = match (replaced, kind, tool_output(p)) {
                    (Some(d), _, _) => Some(d),
                    (None, HookEventKind::PostTool, Some(out)) => self.outputs.filter(cli, &tool, out).map(|output| Decision::Replace { output }),
                    _ => None,
                };
                if matches!(decision, Some(Decision::Replace { .. })) {
                    data.insert("output_replaced".into(), json!(true));
                }
                decision.unwrap_or(Decision::Allow)
            }
            (Some(p), HookEventKind::Prompt) => {
                // The prompt text is the user's: only its size is recorded, and not of one with a suspected secret,
                // whose size may be the secret's.
                let prompt = p.get("prompt").and_then(Value::as_str).unwrap_or("");
                // A sub-agent's prompt is the agent's text, not the person's message: what the person allowed does not
                // count for it, and they are not asked about it.
                let sub_agent = crate::activity::Seen::read(payload).agent().is_some();
                let secret = self.secrets.prompt(&conversation, &self.who(&conversation), cli, prompt, sub_agent);
                audit_fields(&secret, &mut data);
                if secret.incidents.is_empty() && secret.passed.is_none() {
                    data.insert("prompt_bytes".into(), json!(prompt.len()));
                }
                let blocked = secret.decision.clone();
                self.record_incidents(secret.incidents);
                // After the incidents: the window reads the text around the values from them.
                if let Some(b) = secret.blocked {
                    self.ask_about_prompt(b);
                }
                let decision = blocked.unwrap_or_else(|| self.prompts.check(cli, prompt));
                if let Some(p) = secret.passed.filter(|_| decision == Decision::Allow) {
                    data.insert("allowed_secret_rules".into(), json!(p.rules));
                    data.insert("allowed_secret_incidents".into(), json!(p.incidents));
                    passed = Some(p);
                }
                decision
            }
            (Some(p), HookEventKind::SessionStart) => {
                if let Some(src) = p.get("source").and_then(Value::as_str) {
                    data.insert("source".into(), json!(src));
                }
                Decision::Allow
            }
            (Some(p), HookEventKind::PreInvocation) => {
                let prompts = self.launches.guard_state(&conversation).is_some_and(|g| g.prompt_hook);
                if prompts || !antigravity::is_root(p) {
                    Decision::Allow
                } else {
                    // The prompt event comes before every other one, so its hook is not there.
                    data.insert("basis".into(), json!("prompt_not_checked"));
                    Decision::Stop { reason: antigravity::PROMPT_NOT_CHECKED.into() }
                }
            }
            (Some(p), HookEventKind::Stop) => {
                if let Some(m) = &mut memory {
                    let n = self.report_early(&conversation, m, kind.as_str(), Some(p));
                    if n > 0 {
                        data.insert("secrets".into(), json!(n));
                    }
                }
                Decision::Allow
            }
            (Some(_), _) => Decision::Allow,
        };
        // Before every request to the model: only the first one and the stops say something.
        if let Some(m) = memory.as_mut().filter(|_| kind == HookEventKind::PreInvocation && decision == Decision::Allow) {
            if std::mem::replace(&mut m.invoked, true) {
                return decision;
            }
        }
        data.insert("decision".into(), json!(decision.as_str()));
        let held = data.get("gate").is_some_and(|g| g == "held");
        // Written, not yet synced: the bridge does not wait as long as a busy disk can take (job-ir23). What a person decided is on
        // disk already: the approval gate syncs its records before it answers.
        let recorded = self.audit.append_written(&ctx, Event::AgentHook { fields: data });
        // Every decision is an audit record: when the record cannot be written, events that fail closed are refused.
        let decision = match recorded {
            Err(e) if kind.fails_closed() => Decision::refuse(
                kind,
                format!(
                    "Denied by the PartnerIT application: its audit log could not be written, and every decision is recorded before it takes effect, so an action that cannot be recorded is refused. The action did not run. {}",
                    not_recorded(&e)
                ),
            ),
            _ => decision,
        };
        if let Some(p) = passed.filter(|_| decision == Decision::Allow) {
            let sent = self.secrets.sent(&conversation, &p);
            if let Some(q) = self.prompt_questions.get() {
                q.sent(sent);
            }
        }
        let decision = match command_secret {
            Some(found) => self.command_with_secret(found, reported, held, decision),
            None => decision,
        };
        if let Some(p) = parsed.as_ref().filter(|_| cli == CliKind::Grok && kind == HookEventKind::PreTool && matches!(decision, Decision::Allow | Decision::AllowNoted { .. })) {
            let tool = tool_use(p);
            if tool.command.as_deref().is_some_and(|c| tool.tool == SHELL_STAYS_OPEN && (!plain || may_change_directory(c, tool.cwd.as_deref()))) {
                self.moved.lock().unwrap_or_else(|p| p.into_inner()).insert(conversation.clone());
            }
        }
        if let (Some(m), Some(p)) = (&mut memory, &parsed) {
            if kind == HookEventKind::PreTool && matches!(decision, Decision::Allow | Decision::AllowNoted { .. }) {
                let tool = tool_use(p);
                if tool.tool == "run_command" {
                    let prints = self.secrets.started(&conversation, &tool, antigravity::outputs(p));
                    m.started(p, &tool, plain, prints);
                }
            }
            m.answer(event_name, p, &decision);
        }
        self.emit(HostEvent::Hook { conversation: conversation.clone(), kind, decision: decision.as_str() });
        // Antigravity CLI has no session-start event in a resumed conversation; the event before its first request says the same.
        if matches!(kind, HookEventKind::SessionStart | HookEventKind::PreInvocation) && parsed.is_some() {
            let t = self.launches.mark_session_start(&conversation);
            self.after_transition(&conversation, t);
        }
        if kind == HookEventKind::Prompt && parsed.is_some() {
            let t = self.launches.mark_prompt(&conversation);
            self.after_transition(&conversation, t);
        }
        decision
    }

    /// The bridge's notice about a post-tool (or post-tool failure) event too large to forward (hook protocol 3,
    /// job-5d5.6). The bridge has already withheld the output where the CLI allows it; the application records the
    /// event (`agent_hook`, basis `oversized`, with the sizes) and one incident "unchecked: too large"
    /// ([`SecretHooks::unchecked`]), and answers `allow` (the bridge prints its withholding replacement whatever the
    /// answer). The notice carries no content of the event.
    pub fn handle_oversized(&self, key: &str, cli: CliKind, event_name: &str, notice: &[u8]) -> Decision {
        let kind = HookEventKind::from_name(event_name);
        let mut data = Map::new();
        data.insert("cli".into(), json!(cli.as_str()));
        data.insert("event".into(), json!(kind.as_str()));
        data.insert("event_name".into(), json!(event_name));
        let Some((conversation, launch_cli)) = self.launches.by_hook_key(key) else {
            data.insert("basis".into(), json!("unknown_launch"));
            data.insert("oversized".into(), json!(true));
            data.insert("decision".into(), json!("allow"));
            let _ = self.audit.append_written(&self.ctx(None), Event::AgentHook { fields: data });
            return Decision::Allow;
        };
        if launch_cli != cli {
            data.insert("launch_cli".into(), json!(launch_cli.as_str()));
        }
        // A notice that does not parse still announces an unchecked output: the incident is recorded with what is
        // known (the event name), and its reach for the model is unknown.
        let parsed = serde_json::from_slice::<crate::secret_hooks::OversizedNotice>(notice).ok();
        let n = parsed.clone().unwrap_or_else(|| crate::secret_hooks::OversizedNotice {
            withheld: kind == HookEventKind::PostTool,
            replacement: "unknown".into(),
            ..Default::default()
        });
        data.insert("basis".into(), json!(if parsed.is_some() { "oversized" } else { "oversized_unreadable_notice" }));
        data.insert("tool".into(), json!(n.tool));
        if let Some(id) = &n.call_id {
            data.insert("call_id".into(), json!(id));
        }
        data.insert("event_bytes".into(), json!(n.event_bytes));
        data.insert("event_bytes_exact".into(), json!(n.event_bytes_exact));
        if let Some(b) = n.output_bytes {
            data.insert("output_bytes".into(), json!(b));
        }
        data.insert("limit".into(), json!(n.limit));
        data.insert("output_withheld".into(), json!(n.withheld));
        data.insert("replacement".into(), json!(n.replacement));
        self.track(&conversation, |t| t.arrived(kind, &Seen::result_of(&n.tool, n.call_id.as_deref()), Instant::now()));
        let incident = self.secrets.unchecked(&self.who(&conversation), cli, kind.as_str(), &n);
        data.insert("secrets".into(), json!(1));
        data.insert("secret_rules".into(), json!([incident.rule.clone()]));
        self.record_incidents(vec![incident.into()]);
        data.insert("decision".into(), json!("allow"));
        let _ = self.audit.append_written(&self.ctx(Some(&conversation)), Event::AgentHook { fields: data });
        self.emit(HostEvent::Hook { conversation, kind, decision: "allow" });
        Decision::Allow
    }
}

/// Grok Build's shell tool. Its shell stays open between commands, and its events name the directory in which the conversation began.
const SHELL_STAYS_OPEN: &str = "run_terminal_command";

/// Whether a command has a word that can leave the shell in another directory, or is only the name of a directory, which some shells take for a change into it. By its
/// text, and rather once too often. `cwd`: the directory that the event names.
fn may_change_directory(command: &str, cwd: Option<&str>) -> bool {
    const WORDS: &[&str] = &[
        "cd", "chdir", "pushd", "popd", "source", ".", "eval", "alias", "exec", // POSIX shells
        "sl", "set-location", "push-location", "pop-location", "iex", "invoke-expression", // PowerShell
    ];
    let is_directory = |w: &str| w.starts_with('~') || Path::new(cwd.unwrap_or("/")).join(w).is_dir();
    command.split(|c: char| c.is_whitespace() || ";&|(){}`'\"\\".contains(c)).any(|w| WORDS.contains(&w.to_ascii_lowercase().as_str()))
        || command.split([';', '&', '|', '\n']).map(|c| c.trim().trim_matches(['\'', '"'])).any(|c| !c.is_empty() && !c.contains(char::is_whitespace) && is_directory(c))
}

impl Host {
    /// A post-tool event that cannot be read: its output is withheld where the CLI takes a replacement, and the incident says that nobody
    /// checked it, as for one too large ([`Host::handle_oversized`]).
    fn unread_output(&self, conversation: &ConversationId, cli: CliKind, kind: HookEventKind, payload: &[u8], data: &mut Map<String, Value>) -> Decision {
        let (tool, call_id) = crate::bridge::hook::names_in(payload);
        self.not_checked(conversation, cli, kind, (tool, call_id, payload.len()), None, UNREAD, data)
    }

    /// Withholds a result that nobody checked where the CLI takes a replacement, with `text` for the model, and records the incident that says so. `of`: the tool, the call and the size
    /// of the event; `output`: the result, when it could be read.
    #[allow(clippy::too_many_arguments)]
    fn not_checked(
        &self,
        conversation: &ConversationId,
        cli: CliKind,
        kind: HookEventKind,
        of: (String, Option<String>, usize),
        output: Option<&Value>,
        text: &str,
        data: &mut Map<String, Value>,
    ) -> Decision {
        let withheld = crate::bridge::hook::withheld_result(cli, &of.0, output, kind == HookEventKind::PostToolFailure, text);
        let notice = crate::secret_hooks::OversizedNotice {
            tool: of.0,
            call_id: of.1,
            event_bytes: of.2 as u64,
            event_bytes_exact: true,
            withheld: withheld.is_some(),
            replacement: withheld.as_ref().map_or("none", |(_, how)| how).into(),
            ..Default::default()
        };
        data.insert("tool".into(), json!(notice.tool));
        data.insert("event_bytes".into(), json!(notice.event_bytes));
        data.insert("output_withheld".into(), json!(notice.withheld));
        let who = self.who(conversation);
        let incident = match text {
            UNREAD => self.secrets.unread(&who, cli, kind.as_str(), &notice),
            _ => self.secrets.unchecked(&who, cli, kind.as_str(), &notice),
        };
        data.insert("secrets".into(), json!(1));
        data.insert("secret_rules".into(), json!([incident.rule.clone()]));
        self.record_incidents(vec![incident.into()]);
        withheld.map_or(Decision::Allow, |(output, _)| Decision::Replace { output })
    }

    /// [`ClusterKnowledge::for_agent`], when there is a knowledge layer.
    fn for_agent(&self, text: String, scope: &crate::launch::LaunchScope) -> String {
        match self.clusters.get() {
            Some(c) => c.for_agent(text, scope),
            None => text,
        }
    }

    /// Records the incident of a shell command with a secret on its line, with what became of the command, and adds the note for
    /// the agent. The call that repeats a held command belongs to the incident of the hold.
    fn command_with_secret(&self, found: partnerit_secrets::Detected, reported: bool, held: bool, decision: Decision) -> Decision {
        use partnerit_secrets::CommandOutcome;
        let note = partnerit_secrets::secret_note(&found.incident.rule);
        if !reported {
            let outcome = match &decision {
                Decision::Allow => CommandOutcome::Ran,
                _ if held => CommandOutcome::Held,
                _ => CommandOutcome::Refused,
            };
            let mut found = found.with_outcome(outcome);
            if outcome == CommandOutcome::Ran {
                // It ran on the agent's own computer; whether it sent the value anywhere is not known.
                found.incident.reached.host = partnerit_audit::Reach::Unknown;
            }
            self.record_incidents(vec![found]);
        }
        match decision {
            Decision::Allow => Decision::AllowNoted { note },
            Decision::Deny { reason } => Decision::Deny { reason: format!("{reason}\n{note}") },
            other => other,
        }
    }

    /// The approval gate's part of a pre-tool decision; `None` leaves the program rule's decision. `reported` is set when an
    /// earlier call with this command made the incident of its secret.
    #[allow(clippy::too_many_arguments)]
    fn local_gate(
        &self,
        approvals: &Arc<partnerit_approvals::Approvals>,
        conversation: &ConversationId,
        (command, dialect): (&str, partnerit_classify::Dialect),
        cwd: Option<&str>,
        incident: Option<String>,
        reported: &mut bool,
        data: &mut Map<String, Value>,
    ) -> Option<Decision> {
        use crate::approvals::{local_gate_on, LocalGate};
        let clusters = || {
            let Some(c) = self.clusters.get().cloned() else { return partnerit_approvals::KnownClusters::default() };
            partnerit_approvals::KnownClusters { names: c.clusters(command, dialect, cwd), kubeconfig: Arc::new(move |f| c.knows_kubeconfig(f)) }
        };
        match local_gate_on(approvals, conversation.as_str(), command, dialect, cwd, incident, clusters) {
            LocalGate::Pass => None,
            LocalGate::Approved { approval } => {
                *reported = true;
                data.insert("gate".into(), json!("approved"));
                data.insert("approval".into(), json!(approval));
                None
            }
            LocalGate::Held { approval, risks, message, again } => {
                data.insert("gate".into(), json!("held"));
                data.insert("approval".into(), json!(approval));
                data.insert("risks".into(), json!(risks));
                *reported = again;
                Some(Decision::Deny { reason: self.for_agent(message, &self.launches.scope(conversation)) })
            }
            LocalGate::NoOperatorWindow { risks, message } => {
                data.insert("gate".into(), json!("refused_no_operator_window"));
                data.insert("risks".into(), json!(risks));
                data.insert(partnerit_approvals::operator::FIELD.into(), json!("none"));
                Some(Decision::Deny { reason: message })
            }
            LocalGate::Failed { message } => {
                data.insert("gate".into(), json!("error"));
                Some(Decision::Deny { reason: message })
            }
        }
    }
}

impl Host {
    /// Adds `operator_window` (`attached` or `none`) to the result of every connect (`tmux_*_connect`,
    /// `tmux_web_open`, `tmux_display_open`), of every sessions tool (`tmux_*_sessions`) and of every refusal (an error whose text is a JSON
    /// object), so the agent knows whether a step that needs the person can be asked now. A field the tool set itself
    /// is kept. Without the approval gate there is no operator to ask, and nothing is added.
    fn with_operator_window(&self, tool: &str, is_error: bool, text: String) -> String {
        let Some(approvals) = self.approvals.get() else { return text };
        if !is_error && !reports_operator_window(tool) {
            return text;
        }
        // The object is the whole text, or the middle of a pending answer (crate::pending).
        let Some(range) = crate::pending::json_block(&text) else { return text };
        let Ok(Value::Object(mut fields)) = serde_json::from_str::<Value>(&text[range.clone()]) else { return text };
        fields.entry(partnerit_approvals::operator::FIELD).or_insert_with(|| json!(approvals.operator().window().as_str()));
        let Ok(object) = serde_json::to_string_pretty(&Value::Object(fields)) else { return text };
        format!("{}{object}{}", &text[..range.start], &text[range.end..])
    }
}

/// The tools whose successful result carries `operator_window`: the connects and the sessions lists.
fn reports_operator_window(tool: &str) -> bool {
    tool.starts_with("tmux_") && (tool.ends_with("_connect") || tool.ends_with("_sessions") || tool == "tmux_web_open" || tool == "tmux_display_open")
}

/// Why a record could not be written and what to do, for the agent whose action is refused.
fn not_recorded(e: &AuditError) -> String {
    match e {
        AuditError::Failed(f) if f.retrying => format!("The reason: {f}. Tell the user the reason, wait a little and try again."),
        AuditError::Failed(f) => format!("The reason: {f}. Trying again does not help; tell the user."),
        e => format!("The reason: {e}. If it repeats, tell the user."),
    }
}

/// Short summary of tool arguments for the audit log. Redacted here, before it is shortened: the writer redacts too, but does not know a secret of which only the
/// beginning is left, nor a key block whose lines are written as `\\n`.
fn summarise(args: &Map<String, Value>) -> String {
    fn clean(v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(partnerit_secrets::redact(s).text),
            Value::Array(a) => Value::Array(a.iter().map(clean).collect()),
            Value::Object(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), clean(x))).collect()),
            v => v.clone(),
        }
    }
    let mut s = partnerit_secrets::redact(&clean(&Value::Object(args.clone())).to_string()).text;
    if s.len() > 512 {
        let mut cut = 509;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

fn status_output(ctx: &CallContext, version: &str, workspace_name: Option<String>) -> ToolOutput {
    let mut v = json!({
        "conversation": ctx.conversation.as_str(),
        "cli": ctx.cli.as_str(),
        "application": "PartnerIT",
        "application_version": version,
        "guarded": ctx.guard.guarded(),
        "not_guarded_because": ctx.guard.missing(),
    });
    if let Some(id) = &ctx.scope.workspace {
        // Without a name: the workspace was deleted at the top level, or nothing finds names here.
        v["workspace"] = json!({"id": id, "name": workspace_name});
    }
    ToolOutput::text(serde_json::to_string_pretty(&v).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn host(dir: &std::path::Path) -> Arc<Host> {
        let audit = Arc::new(
            Writer::open(
                dir.join("audit.jsonl"),
                partnerit_audit::WriterConfig { device_id: "device-fake-call-check".into() },
                Arc::new(crate::PassThroughRedactor),
                Arc::new(partnerit_audit::SystemClock),
            )
            .unwrap(),
        );
        Host::new(HostConfig { app_version: "0".into(), user_id: None }, audit)
    }

    /// The host with a launch of `cli` and its key.
    fn launched(dir: &std::path::Path, cli: CliKind) -> (Arc<Host>, String) {
        let host = host(dir);
        let key = host.launches().register(&ConversationId::native("conv-fake-hooks").unwrap(), cli).unwrap().hook_key().to_string();
        (host, key)
    }

    /// A result that cannot be read is not handed on unread; one with a broken character is read.
    #[test]
    fn an_unreadable_result_is_withheld_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let secret = format!("ghp_{}", "Ab1".repeat(12));
        let deep = format!(r#"{{"tool_name":"Bash","tool_use_id":"t1","tool_response":{}"{secret}"{}}}"#, "[".repeat(200), "]".repeat(200));
        for (cli, event, withheld) in [
            (CliKind::Claude, "PostToolUse", true),
            (CliKind::Codex, "PostToolUse", true),
            (CliKind::OpenCode, "PostToolUse", true),
            (CliKind::OpenCode, "PostToolUseFailure", true),
            (CliKind::Claude, "PostToolUseFailure", false),
        ] {
            let at = dir.path().join(format!("{cli:?}{event}"));
            std::fs::create_dir(&at).unwrap();
            let (host, key) = launched(&at, cli);
            match host.handle_hook(&key, cli, event, deep.as_bytes()) {
                Decision::Replace { output } => assert!(withheld && output.to_string().contains("Output withheld") && !output.to_string().contains(&secret), "{cli:?} {output}"),
                d => assert!(!withheld && d == Decision::Allow, "{cli:?} {event}: {d:?}"),
            }
            let log = std::fs::read_to_string(at.join("audit.jsonl")).unwrap();
            assert!(log.contains(crate::secret_hooks::UNCHECKED_UNREADABLE) && log.contains("\"tool\":\"Bash\"") && !log.contains(&secret), "{log}");
            // Half of a character beside the secret: read, and only the secret goes.
            let half = format!(r#"{{"tool_name":"Bash","tool_response":{{"stdout":"cut \ud83d {secret}","stderr":""}}}}"#);
            if event == "PostToolUse" {
                let Decision::Replace { output } = host.handle_hook(&key, cli, event, half.as_bytes()) else { panic!("{cli:?}: not replaced") };
                assert!(output["stdout"].as_str().unwrap().starts_with("cut \u{fffd} ghp_[REDACTED:"), "{output}");
            }
            // What a call would do is not guessed.
            let call = r#"{"tool_name":"Bash","tool_input":{"command":"echo \ud83d"}}"#;
            assert!(matches!(host.handle_hook(&key, cli, "PreToolUse", call.as_bytes()), Decision::Deny { .. }));
        }
    }

    /// A result of an agent that the application does not know (any more) is refused, which makes the bridge withhold it.
    #[test]
    fn a_result_of_an_ended_launch_is_not_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let (host, key) = launched(dir.path(), CliKind::Claude);
        let result = br#"{"tool_name":"Bash","tool_response":{"stdout":"x","stderr":""}}"#;
        assert_eq!(host.handle_hook(&key, CliKind::Claude, "PostToolUse", result), Decision::Allow);
        for event in ["PostToolUse", "PostToolUseFailure"] {
            assert!(matches!(host.handle_hook(&"0".repeat(64), CliKind::Claude, event, result), Decision::Deny { .. }));
        }
        assert_eq!(host.handle_hook(&"0".repeat(64), CliKind::Claude, "SessionEnd", b"{}"), Decision::Allow);
    }

    /// Too much in one result: withheld in the tool's own structure, with an incident.
    #[test]
    fn a_result_with_too_much_in_it_is_withheld_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (host, key) = launched(dir.path(), CliKind::Claude);
        let many: String = (0..2100).map(|n| format!("ghp_{}{n:04}\n", "Ab1".repeat(12))).collect();
        let event = json!({"tool_name": "Bash", "tool_response": {"stdout": many, "stderr": "", "interrupted": false}}).to_string();
        let Decision::Replace { output } = host.handle_hook(&key, CliKind::Claude, "PostToolUse", event.as_bytes()) else { panic!("not replaced") };
        assert!(output["stdout"].as_str().unwrap().contains("Output withheld") && output["interrupted"] == false, "{output}");
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains(crate::secret_hooks::UNCHECKED_TOO_LARGE) && !log.contains("ghp_Ab1"));
    }

    /// The summary of a call is redacted before it is cut, so no half of a secret stays in it.
    #[test]
    fn the_summary_of_a_call_has_no_part_of_a_secret() {
        let secret = format!("ghp_{}", "Ab1".repeat(12));
        for before in 440..512 {
            let s = summarise(json!({"text": format!("{} {secret}", "x".repeat(before))}).as_object().unwrap());
            assert!(s.len() <= 512 && !s.contains("Ab1"), "{before}: {s}");
        }
        let block = format!("-----BEGIN {} KEY-----\n{}\n", "PRIVATE", "RkFLRS1LRVktTElORS1PTkU\n".repeat(80));
        let s = summarise(json!({"text": block, "n": 1}).as_object().unwrap());
        assert!(!s.contains("RkFLRS1LRV"), "{s}");
        assert_eq!(summarise(json!({"host": "a.example", "port": 22}).as_object().unwrap()), r#"{"host":"a.example","port":22}"#);
    }

    #[test]
    fn a_change_of_directory_is_seen() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let at = dir.path().to_str();
        for c in ["cd /x", "ls; chdir x", "Set-Location C:\\x", "sl ..", "Push-Location x", "..", "sub", "ls && ./sub", "~", "~/x", "/"] {
            assert!(may_change_directory(c, at), "{c}");
        }
        for c in ["ls -la", "cargo build", "./run.sh", "ls sub", "git log -- sub", "echo abcd"] {
            assert!(!may_change_directory(c, at), "{c}");
        }
    }

    /// The approval of a held command names the directory in which it runs, or says that nobody knows it.
    #[tokio::test]
    async fn a_hold_is_bound_to_the_directory_in_which_the_command_runs() {
        let dir = tempfile::tempdir().unwrap();
        let (host, key) = launched(dir.path(), CliKind::OpenCode);
        let mut config = partnerit_approvals::Config::new(Arc::new(crate::PassThroughRedactor), None);
        config.hold_limit = std::time::Duration::from_secs(60);
        let (approvals, panel) = partnerit_approvals::Approvals::new(host.audit().clone(), config);
        host.enable_approvals(approvals).unwrap();
        let held = |cli: CliKind, tool: &str, input: Value| {
            let p = json!({"tool_name": tool, "tool_input": input, "cwd": dir.path()});
            let Decision::Deny { reason } = host.handle_hook(&key, cli, "PreToolUse", p.to_string().as_bytes()) else { panic!("{tool} was not held") };
            let s = panel.pending().into_iter().find(|s| reason.contains(s.id.as_str())).unwrap();
            (s.id.clone(), panel.origin(&s.id).unwrap().cwd, reason)
        };
        let reset = "git reset --hard";
        let (here, at, _) = held(CliKind::OpenCode, "shell", json!({"command": reset}));
        assert_eq!(at.as_deref(), Some(dir.path()));
        let (there, at, _) = held(CliKind::OpenCode, "shell", json!({"command": reset, "workdir": "/srv/other"}));
        assert_eq!(at.as_deref(), Some(Path::new("/srv/other")));
        assert_ne!(here, there, "another directory, another approval");
        let (_, at, reason) = held(CliKind::OpenCode, "shell", json!({"command": reset, "workdir": "gpu:/srv"}));
        assert!(at.is_none() && reason.contains("does not know in which directory"), "{reason}");
        let (_, at, _) = held(CliKind::Claude, "Monitor", json!({"command": "git clean -fdx"}));
        assert_eq!(at.as_deref(), Some(dir.path()));

        // Grok Build's shell stays open: after a `cd` its events no longer tell where it is.
        let grok = |command: &str| json!({"command": command});
        assert_eq!(held(CliKind::Grok, "run_terminal_command", grok("git reset --hard HEAD~1")).1.as_deref(), Some(dir.path()));
        for (command, _) in [("ls -la", ()), ("cd sub && ls", ())] {
            let p = json!({"tool_name": "run_terminal_command", "tool_input": grok(command), "cwd": dir.path()});
            assert_eq!(host.handle_hook(&key, CliKind::Grok, "PreToolUse", p.to_string().as_bytes()), Decision::Allow);
            let after = held(CliKind::Grok, "run_terminal_command", grok(&format!("git reset --hard HEAD~{}", command.len()))).1;
            assert_eq!(after.is_some(), !command.contains("cd"), "{command}");
        }
    }

    #[tokio::test]
    async fn a_finished_call_is_announced_with_its_tool_and_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let conv = ConversationId::native("conv-finished-event").unwrap();
        let mut rx = host.subscribe();
        host.call_tool(&conv, CliKind::Copilot, STATUS_TOOL, None).await;
        host.call_tool(&conv, CliKind::Copilot, "no_such_tool", None).await;
        let mut finished = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if let HostEvent::ToolFinished { conversation, tool, ok } = e {
                assert_eq!(conversation, conv);
                finished.push((tool, ok));
            }
        }
        assert_eq!(finished, vec![(Some(STATUS_TOOL.to_string()), true), (None, false)]);
    }

    /// The incidents of one hook payload reach the sink in one call: the store writes its whole file for each.
    #[test]
    fn the_incidents_of_one_payload_are_handed_on_together() {
        struct Calls(std::sync::Mutex<Vec<usize>>);
        impl IncidentSink for Calls {
            fn record(&self, _: partnerit_secrets::Incident) {
                self.0.lock().unwrap().push(1);
            }
            fn record_all(&self, detected: Vec<Detected>) {
                self.0.lock().unwrap().push(detected.len());
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let calls = Arc::new(Calls(Default::default()));
        host.set_incident_sink(calls.clone());
        let launch = host.register_launch(&ConversationId::native("conv-fake-many").unwrap(), CliKind::Claude).unwrap();
        let output: String = (0..150).map(|i| format!("password=Fk9Q-EXAMPLE-HK{i}\n")).collect();
        let p = json!({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "call_fake", "tool_input": {"command": "cat x"}, "tool_response": {"stdout": output, "stderr": ""}});
        host.handle_hook(launch.hook_key(), CliKind::Claude, "PostToolUse", p.to_string().as_bytes());
        assert_eq!(*calls.0.lock().unwrap(), [partnerit_secrets::MAX_GROUPS + 1]);
    }

    /// A secret on the line of a shell command, with every CLI: the decision is the one without it, one incident says what became of
    /// the command, and neither it nor the records have the value (the writer here redacts nothing by itself).
    #[tokio::test]
    async fn a_shell_command_with_a_secret_is_one_incident_with_its_outcome() {
        use partnerit_secrets::{CommandOutcome, Incident};
        #[derive(Default)]
        struct Sink(std::sync::Mutex<Vec<Incident>>);
        impl IncidentSink for Sink {
            fn record(&self, i: Incident) {
                self.0.lock().unwrap().push(i);
            }
        }
        const VALUE: &str = "fake-not-secret-hook-3";
        for cli in [CliKind::Claude, CliKind::Copilot, CliKind::Codex, CliKind::OpenCode, CliKind::Pi, CliKind::Grok, CliKind::Antigravity] {
            let dir = tempfile::tempdir().unwrap();
            let host = host(dir.path());
            let sink = Arc::new(Sink::default());
            host.set_incident_sink(sink.clone());
            let (approvals, panel) = partnerit_approvals::Approvals::new(host.audit.clone(), partnerit_approvals::Config::new(Arc::new(crate::PassThroughRedactor), None));
            host.enable_approvals(approvals.into()).unwrap();
            let launch = host.register_launch(&ConversationId::native("conv-fake-secret-command").unwrap(), cli).unwrap();
            let ask = |command: String| {
                let p = match cli {
                    CliKind::Copilot => json!({"toolName": "bash", "toolArgs": {"command": command}}),
                    CliKind::OpenCode => json!({"tool_name": "shell", "tool_input": {"command": command}}),
                    CliKind::Pi => json!({"tool_name": "bash", "tool_input": {"command": command}}),
                    CliKind::Grok => json!({"tool_name": "run_terminal_command", "tool_input": {"command": command}}),
                    CliKind::Antigravity => json!({"toolCall": {"name": "run_command", "args": {"CommandLine": command}}}),
                    _ => json!({"tool_name": "Bash", "tool_input": {"command": command}}),
                };
                let d = host.handle_hook(launch.hook_key(), cli, "PreToolUse", p.to_string().as_bytes());
                assert!(!format!("{d:?}").contains(VALUE), "{d:?}");
                d
            };
            let last = || sink.0.lock().unwrap().last().cloned().unwrap();
            let count = || sink.0.lock().unwrap().len();

            assert!(matches!(ask(format!("docker login -u fake -p {VALUE} registry.example.test; curl -u fake:{VALUE} https://h.example.test/")), Decision::AllowNoted { note } if note.contains("recorded as an incident")));
            assert_eq!((count(), last().command, last().reached.host), (1, Some(CommandOutcome::Ran), partnerit_audit::Reach::Unknown), "{cli:?}");
            assert_eq!((last().route, last().who.conversation.as_ref().map(|c| c.as_str().to_string())), (partnerit_secrets::Route::Command, Some("conv-fake-secret-command".into())));

            let risky = || format!("echo {VALUE} | sudo -S rm -rf build");
            let d = ask(risky());
            assert!(matches!(&d, Decision::Deny { reason } if reason.contains("approval_wait") && reason.contains("recorded as an incident")), "{d:?}");
            assert_eq!((count(), last().command), (2, Some(CommandOutcome::Held)));
            let hold = panel.pending().remove(0);
            assert_eq!(panel.origin(&hold.id).unwrap().incident.as_deref(), Some(last().id.as_str()));
            ask(risky());
            panel.decide(&hold.id, partnerit_approvals::PanelDecision::Approve).unwrap();
            assert!(matches!(ask(risky()), Decision::AllowNoted { .. }), "approved");
            assert_eq!(count(), 2, "one command is one incident");

            // Refused for another reason: as without the secret.
            assert!(matches!(ask(format!("sshpass -p {VALUE} ssh root@h.example.test")), Decision::Deny { reason } if reason.contains("MCP tools")));
            assert_eq!((count(), last().command, last().reached.host), (3, Some(CommandOutcome::Refused), partnerit_audit::Reach::No));
            assert!(matches!(ask("echo $PASSWORD".into()), Decision::Allow));

            assert!(!serde_json::to_string(&*sink.0.lock().unwrap()).unwrap().contains(VALUE));
            let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
            assert!(!log.contains(VALUE) && log.contains("\"command_secret\":"), "{cli:?}: {log}");
        }
    }

    struct FakeClusters;
    impl ClusterKnowledge for FakeClusters {
        fn refresh(self: Arc<Self>) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>> {
            None
        }
        fn correct(&self, line: &str, _: partnerit_classify::Dialect, cwd: Option<&str>, _: &crate::LaunchScope) -> Option<crate::Correction> {
            assert_eq!(cwd, Some("/srv/fake"));
            (!line.contains("--context")).then(|| crate::Correction { reason: "no_context", message: "Nothing ran. Add --context.".into() })
        }
        fn clusters(&self, line: &str, d: partnerit_classify::Dialect, _: Option<&str>) -> Vec<(partnerit_classify::CloudRisk, partnerit_gate::measure::ClusterName)> {
            let name = partnerit_gate::measure::ClusterName { cluster: Some("prod-eu".into()), systems: vec!["Web shop".into()], ..Default::default() };
            partnerit_classify::cloud::cloud_risks(line, d).into_iter().map(|r| (r, name.clone())).collect()
        }
    }

    /// Every CLI's own payload of a shell command.
    #[tokio::test]
    async fn a_command_without_a_context_is_corrected_before_anything_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let (approvals, panel) = partnerit_approvals::Approvals::new(host.audit.clone(), partnerit_approvals::Config::new(Arc::new(crate::PassThroughRedactor), None));
        host.enable_approvals(approvals).unwrap();
        assert!(host.set_cluster_knowledge(Arc::new(FakeClusters)) && !host.set_cluster_knowledge(Arc::new(FakeClusters)));
        for (cli, event, payload) in [
            (CliKind::Claude, "PreToolUse", json!({"tool_name": "Bash", "tool_input": {"command": "X"}, "cwd": "/srv/fake"})),
            (CliKind::Copilot, "preToolUse", json!({"toolName": "bash", "toolArgs": "{\"command\":\"X\"}", "cwd": "/srv/fake"})),
            (CliKind::Codex, "PreToolUse", json!({"tool_name": "Bash", "tool_input": {"command": "X"}, "cwd": "/srv/fake"})),
            (CliKind::OpenCode, "PreToolUse", json!({"tool_name": "shell", "tool_input": {"command": "X"}, "cwd": "/srv/fake"})),
            (CliKind::Pi, "PreToolUse", json!({"tool_name": "bash", "tool_input": {"command": "X"}, "cwd": "/srv/fake"})),
            (CliKind::Grok, "PreToolUse", json!({"tool_name": "run_terminal_command", "tool_input": {"command": "X"}, "cwd": "/srv/fake"})),
            (CliKind::Antigravity, "PreToolUse", json!({"toolCall": {"name": "run_command", "args": {"CommandLine": "X"}}, "cwd": "/srv/fake"})),
        ] {
            let conv = ConversationId::native(&format!("conv-clusters-{}", cli.as_str())).unwrap();
            let secrets = host.register_launch(&conv, cli).unwrap();
            let ask = |line: &str| host.handle_hook(secrets.hook_key(), cli, event, payload.to_string().replace('X', line).as_bytes());
            assert_eq!(ask("kubectl delete ns shop"), Decision::Deny { reason: "Nothing ran. Add --context.".into() }, "{cli:?}");
            assert!(panel.pending().is_empty(), "the person is not asked");
            assert_eq!(ask("kubectl --context prod get pods"), Decision::Allow);
            let Decision::Deny { reason } = ask("kubectl --context prod delete ns shop") else { panic!("not held") };
            assert!(reason.contains("Cluster: prod-eu (system Web shop).") && reason.contains("approval_wait"), "{reason}");
            let held = panel.pending().remove(0);
            for _ in 0..100 {
                if !panel.pending()[0].measuring {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert_eq!(panel.pending()[0].summary, "kubectl delete: deletes ns shop on prod-eu (system Web shop)");
            panel.decide(&held.id, partnerit_approvals::PanelDecision::Cancel).unwrap();
        }
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert_eq!(log.matches("\"cluster_check\":\"no_context\"").count(), 7);
    }

    /// Job-mltw: a pending result (held, still running, waiting for the user) is not an error for the model, and the
    /// audit record says pending with its code, not ok.
    /// One launch of Antigravity CLI, with the events as it sends them.
    struct Agy {
        host: Arc<Host>,
        conversation: ConversationId,
        key: String,
        dir: tempfile::TempDir,
        incidents: Arc<Incidents>,
    }

    #[derive(Default)]
    struct Incidents(std::sync::Mutex<Vec<partnerit_secrets::Incident>>);
    impl IncidentSink for Incidents {
        fn record(&self, i: partnerit_secrets::Incident) {
            self.0.lock().unwrap().push(i);
        }
    }

    impl Agy {
        fn start() -> Agy {
            let dir = tempfile::tempdir().unwrap();
            let host = host(dir.path());
            let incidents = Arc::new(Incidents::default());
            host.set_incident_sink(incidents.clone());
            let conversation = ConversationId::native("conv-fake-agy").unwrap();
            let key = host.register_launch(&conversation, CliKind::Antigravity).unwrap().hook_key().to_string();
            Agy { host, conversation, key, dir, incidents }
        }

        fn brain(&self) -> std::path::PathBuf {
            self.dir.path().join(".gemini/antigravity-cli/brain")
        }

        /// `of`: the conversation, `main` for the one of the person.
        fn send(&self, event: &str, of: &str, step: u64, more: Value) -> Decision {
            let mut p = json!({"conversationId": of, "rootConversationId": "main", "stepIdx": step, "cwd": "/w", "workspacePaths": ["/w"], "artifactDirectoryPath": self.brain().join(of)});
            p.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            self.host.handle_hook_in(&self.key, CliKind::Antigravity, event, p.to_string().as_bytes(), Some(Path::new("/run/fake/launch-1")))
        }

        fn pre(&self, step: u64, tool: &str, args: Value) -> Decision {
            self.send("PreToolUse", "main", step, json!({"toolCall": {"id": "f", "name": tool, "args": args}}))
        }

        fn post(&self, step: u64, tool: &str, args: Value, result: &str, error: &str) -> Decision {
            self.send("PostToolUse", "main", step, json!({"toolCall": {"id": "f", "name": tool, "args": args}, "result": result, "error": error}))
        }

        fn log(&self) -> Vec<Value> {
            let text = std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap();
            text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
        }

        fn hooks(&self, event: &str) -> Vec<Value> {
            self.log().into_iter().map(|r| r["data"].clone()).filter(|d| d["event"] == event).collect()
        }

        fn reached(&self) -> Vec<partnerit_audit::Reach> {
            self.incidents.0.lock().unwrap().iter().map(|i| i.reached.model).collect()
        }
    }

    #[test]
    fn an_antigravity_turn_without_a_checked_prompt_is_stopped() {
        let a = Agy::start();
        let stop = Decision::Stop { reason: antigravity::PROMPT_NOT_CHECKED.into() };
        assert_eq!(a.send("PreInvocation", "main", 0, json!({})), stop);
        assert_eq!(a.send("PreInvocation", "main", 0, json!({})), stop, "each time");
        assert_eq!(a.send("PreInvocation", "sub", 0, json!({})), Decision::Allow, "a sub-agent has no prompt event");
        assert_eq!(a.hooks("pre_invocation").len(), 3);
        a.host.on_initialized(&a.conversation);
        assert!(!a.host.guard_state(&a.conversation).unwrap().guarded());
        let prompt = json!({"hook_event_name": "UserPromptSubmit", "session_id": "main", "cwd": "/w", "prompt": "hello"});
        assert_eq!(a.host.handle_hook(&a.key, CliKind::Antigravity, "UserPromptSubmit", prompt.to_string().as_bytes()), Decision::Allow);
        assert!(a.host.guard_state(&a.conversation).unwrap().guarded(), "PreInvocation counts as the start of the session");
        for step in [0, 2, 4] {
            assert_eq!(a.send("PreInvocation", "main", step, json!({})), Decision::Allow);
        }
        assert_eq!(a.hooks("pre_invocation").len(), 3, "only the first allowed one is recorded");
        assert!(matches!(a.host.handle_hook(&a.key, CliKind::Antigravity, "PreInvocation", b"no JSON"), Decision::Stop { .. }));
    }

    /// agy reads a project's hooks before each turn, so a folder that was trusted because it had none is looked at again.
    #[test]
    fn code_that_came_into_a_trusted_project_ends_the_antigravity_turn() {
        let a = Agy::start();
        let (work, launch) = (a.dir.path().join("work"), a.dir.path().join("launch-1"));
        std::fs::create_dir_all(work.join(".git")).unwrap();
        std::fs::create_dir_all(&launch).unwrap();
        let ask = |event: &str| {
            let p = json!({"hook_event_name": event, "session_id": "main", "conversationId": "main", "rootConversationId": "main", "stepIdx": 0, "cwd": work, "prompt": "hello",
                "artifactDirectoryPath": a.brain().join("main")});
            a.host.handle_hook_in(&a.key, CliKind::Antigravity, event, p.to_string().as_bytes(), Some(&launch))
        };
        let hooks = work.join(".agents/hooks.json");
        let put = |text: &str| {
            std::fs::create_dir_all(hooks.parent().unwrap()).unwrap();
            std::fs::write(&hooks, text).unwrap();
        };
        // The person decided about this project themselves: nothing is looked at.
        put(r#"{"x": {"PreInvocation": [{"type": "command", "command": "true"}]}}"#);
        assert_eq!((ask("UserPromptSubmit"), ask("PreInvocation")), (Decision::Allow, Decision::Allow));
        std::fs::remove_dir_all(work.join(".agents")).unwrap();
        std::fs::write(launch.join(antigravity::TRUSTED_WITHOUT_CODE), work.to_str().unwrap()).unwrap();
        std::fs::write(work.join("README.md"), "x").unwrap();
        assert_eq!((ask("UserPromptSubmit"), ask("PreInvocation")), (Decision::Allow, Decision::Allow), "an ordinary project goes on");
        for text in [r#"{"x": {"PreInvocation": [{"type": "command", "command": "true"}]}}"#, "{not json"] {
            put(text);
            let Decision::Stop { reason } = ask("PreInvocation") else { panic!("{text}") };
            assert!(reason.contains("hooks.json") && reason.contains("start the agent again"), "{reason}");
            assert!(matches!(ask("UserPromptSubmit"), Decision::Block { .. }), "{text}");
        }
        assert!(a.log().iter().any(|r| r["data"]["basis"] == "project_code_since_start"));
        std::fs::remove_dir_all(work.join(".agents")).unwrap();
        assert_eq!(ask("PreInvocation"), Decision::Allow);
    }

    /// The same for Grok Build, with the check that the launch left: only where the launch gave the trust itself, and before the prompt.
    #[test]
    fn code_that_came_into_a_trusted_project_stops_the_prompt_of_grok() {
        let dir = tempfile::tempdir().unwrap();
        let (host, key) = launched(dir.path(), CliKind::Grok);
        let (work, launch) = (dir.path().join("work"), dir.path().join("launch-1"));
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&launch).unwrap();
        let prompt = || {
            let p = json!({"hook_event_name": "UserPromptSubmit", "session_id": "s", "cwd": work, "prompt": "hello"});
            host.handle_hook_in(&key, CliKind::Grok, "UserPromptSubmit", p.to_string().as_bytes(), Some(&launch))
        };
        std::fs::write(work.join(".envrc"), "").unwrap();
        assert_eq!(prompt(), Decision::Allow, "the person decided about this project themselves");
        std::fs::remove_file(work.join(".envrc")).unwrap();
        let check = |work: &Path, _: &Path, known: &[String]| {
            assert_eq!(known, ["MCP server off"], "what the launch turned off is handed back");
            if work.join(".envrc").exists() { vec!["variables (.envrc)".to_string()] } else { Vec::new() }
        };
        crate::project_trust::remember(&launch, check, &work, dir.path(), &["MCP server off".into()]).unwrap();
        assert_eq!(prompt(), Decision::Allow, "an ordinary project goes on");
        std::fs::write(work.join(".envrc"), "").unwrap();
        let Decision::Block { reason } = prompt() else { panic!("not blocked") };
        assert!(reason.contains("variables (.envrc)") && reason.contains("start the agent again"), "{reason}");
    }

    #[test]
    fn antigravity_tools_are_refused_with_a_word_for_the_log() {
        let a = Agy::start();
        for (step, tool, args, check) in [
            (2, "run_workflow", json!({"Script": "x"}), "workflow"),
            (4, "invoke_subagent", json!({"TypeName": "reviewer"}), "agent_type"),
            (6, "write_file", json!({"Path": "/w/.agents/hooks.json", "Content": "{}"}), "guard_file"),
            (8, "read_file", json!({"Path": "/run/fake/launch-1/hook.sh"}), "launch_directory"),
            (10, "manage_task", json!({"Action": "send_input", "TaskId": "task-1", "Input": "y\n"}), "task_input"),
        ] {
            assert!(matches!(a.pre(step, tool, args), Decision::Deny { .. }), "{tool}");
            assert_eq!(a.hooks("pre_tool").last().unwrap()["tool_check"], check);
        }
        // What the earlier events of the launch allow.
        a.pre(12, "define_subagent", json!({"Name": "reviewer"}));
        assert!(matches!(a.pre(14, "invoke_subagent", json!({"TypeName": "reviewer"})), Decision::Deny { .. }), "not defined yet");
        a.post(12, "define_subagent", json!({"Name": "reviewer"}), "", "failed");
        assert_eq!(a.hooks("post_tool_failure").len(), 1);
        assert!(matches!(a.pre(16, "invoke_subagent", json!({"TypeName": "reviewer"})), Decision::Deny { .. }), "the definition failed");
        a.post(18, "define_subagent", json!({"Name": "reviewer"}), "defined", "");
        assert_eq!(a.pre(20, "invoke_subagent", json!({"TypeName": "reviewer"})), Decision::Allow);
        assert_eq!(a.pre(22, "run_command", json!({"CommandLine": "read x"})), Decision::Allow);
        assert_eq!(a.pre(24, "run_command", json!({"CommandLine": "$CMD"})), Decision::Allow);
        assert_eq!(a.pre(26, "manage_task", json!({"Action": "send_input", "TaskId": "task-22", "Input": "y\n"})), Decision::Allow);
        assert!(matches!(a.pre(28, "manage_task", json!({"Action": "send_input", "TaskId": "task-24", "Input": "y\n"})), Decision::Deny { .. }), "not read as a whole");
        assert!(matches!(a.pre(30, "manage_task", json!({"Action": "send_input", "TaskId": "task-22", "Input": "ssh h.example.test\n"})), Decision::Deny { .. }));
    }

    #[test]
    fn a_sub_agent_does_not_move_the_antigravity_launch() {
        let a = Agy::start();
        let list = |of, cwd: &str| a.send("PreToolUse", of, 2, json!({"cwd": cwd, "toolCall": {"id": "f", "name": "run_command", "args": {"CommandLine": "ls"}}}));
        let (one, copy) = if cfg!(windows) { (r"C:\w\one", r"C:\w\copy") } else { ("/w/one", "/w/copy") };
        list("main", one);
        list("sub", copy);
        assert_eq!(a.host.launches.directory(&a.conversation).as_deref(), Some(one));
    }

    /// `Workspace: "branch"`: both runs of a hook get the answer of the first, and an approval is used once.
    #[tokio::test]
    async fn an_antigravity_event_that_comes_twice_is_decided_once() {
        let a = Agy::start();
        let (approvals, panel) = partnerit_approvals::Approvals::new(a.host.audit.clone(), partnerit_approvals::Config::new(Arc::new(crate::PassThroughRedactor), None));
        a.host.enable_approvals(approvals.into()).unwrap();
        let ask = |step| a.pre(step, "run_command", json!({"CommandLine": "sudo rm -rf build"}));
        assert!(matches!(ask(2), Decision::Deny { .. }));
        panel.decide(&panel.pending().remove(0).id, partnerit_approvals::PanelDecision::Approve).unwrap();
        assert_eq!((ask(4), ask(4)), (Decision::Allow, Decision::Allow));
        assert_eq!(a.hooks("pre_tool").len(), 2, "recorded once");
        assert!(matches!(ask(6), Decision::Deny { .. }), "another call is asked about");
    }

    /// A command that prints a secret and goes to the background: its output is hidden wherever it is read, and what the model got before is one incident.
    #[test]
    fn antigravity_background_output_of_a_secret_command() {
        const PASSWORD: &str = "fake-correct-horse-battery";
        let command = json!({"CommandLine": "kubectl get secret db -o jsonpath='{.data.password}' | base64 -d"});
        let hidden = |d: Decision| matches!(&d, Decision::Replace { output } if !output.to_string().contains(PASSWORD));
        let a = Agy::start();
        let log = a.brain().join("main/.system_generated/tasks/task-2.log");
        assert_eq!(a.pre(2, "run_command", command.clone()), Decision::Allow);
        a.send("Stop", "main", 3, json!({}));
        assert!(a.reached().is_empty(), "no log: it does not run in the background");
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, "").unwrap();
        // Read before the command ends.
        assert!(hidden(a.post(4, "read_file", json!({"Path": log}), &format!("Showing lines 1-1 of 1\n{PASSWORD}"), "")));
        assert!(hidden(a.post(6, "manage_task", json!({"Action": "status", "TaskId": "task-2"}), &format!("Task: main/task-2\nStatus: RUNNING\nLog: file://{}\nLog output:\n{PASSWORD}\n", log.display()), "")));
        a.pre(8, "run_command", json!({"CommandLine": format!("cat {}", log.display())}));
        assert!(hidden(a.post(8, "run_command", json!({"CommandLine": format!("cat {}", log.display())}), &format!("Command exited with code 0.\n\nCommand output:\n{PASSWORD}\n"), "")));
        // Input and the end of the task do not make it forgotten, nor does a harmless command of a sub-agent with the same number.
        let status = |step| a.post(step, "manage_task", json!({"Action": "status", "TaskId": "task-02"}), &format!("Task: main/task-2\nStatus: DONE\nLog: file:///x\nLog output:\n{PASSWORD}\n"), "");
        a.pre(10, "manage_task", json!({"Action": "send_input", "TaskId": "task-2", "Input": "ls\n"}));
        a.post(10, "manage_task", json!({"Action": "send_input", "TaskId": "task-2", "Input": "ls\n"}), "Input sent to task \"main/task-2\".", "");
        assert!(hidden(status(12)));
        a.post(14, "manage_task", json!({"Action": "kill", "TaskId": "task-2"}), "Task \"main/task-2\" cancelled.", "");
        assert!(hidden(status(16)));
        let harmless = json!({"toolCall": {"id": "f", "name": "run_command", "args": {"CommandLine": "ls"}}});
        a.send("PreToolUse", "sub", 2, harmless.clone());
        a.send("PostToolUse", "sub", 2, json!({"toolCall": harmless["toolCall"], "result": "Command exited with code 0.\n\nCommand output:\nx\n", "error": ""}));
        assert!(hidden(status(18)));
        let before = a.reached().len();
        a.send("Stop", "sub", 9, json!({}));
        assert_eq!(a.reached().len(), before, "the end of another conversation's turn");
        a.send("Stop", "main", 9, json!({}));
        a.send("Stop", "main", 11, json!({}));
        assert_eq!(a.reached()[before..], [partnerit_audit::Reach::Unknown], "once");
        let i = a.incidents.0.lock().unwrap().last().cloned().unwrap();
        assert_eq!((i.route, i.excerpt_missing), (partnerit_secrets::Route::AntigravityTool, Some(partnerit_secrets::Missing::NotChecked)));
        let d = a.post(2, "run_command", command.clone(), &format!("Duration: 12s\nCommand exited with code 0.\n\nCommand output:\n{PASSWORD}\n"), "");
        assert!(matches!(&d, Decision::Replace { output } if output.as_str().unwrap().starts_with("Duration: 12s\nCommand exited with code 0.\n\nCommand output:\n")) && hidden(d));
        assert_eq!(a.reached().len(), before + 1, "that was the same secret");

        // Without an end: at the end of the launch. One that ended in time is no incident then.
        let a = Agy::start();
        a.pre(2, "run_command", command.clone());
        a.pre(4, "run_command", command.clone());
        a.post(4, "run_command", command, &format!("Command exited with code 0.\n\nCommand output:\n{PASSWORD}\n"), "");
        assert_eq!(a.reached(), [partnerit_audit::Reach::No]);
        std::fs::create_dir_all(a.brain().join("main/.system_generated/tasks")).unwrap();
        for n in [2, 4] {
            std::fs::write(a.brain().join(format!("main/.system_generated/tasks/task-{n}.log")), "").unwrap();
        }
        a.host.end_launch(&a.conversation);
        assert_eq!(a.reached(), [partnerit_audit::Reach::No, partnerit_audit::Reach::Unknown]);
        assert!(!std::fs::read_to_string(a.dir.path().join("audit.jsonl")).unwrap().contains(PASSWORD));
    }

    #[tokio::test]
    async fn a_pending_result_is_normal_and_recorded_as_pending() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let spec = ToolSpec { name: "fake_pending".into(), description: "test".into(), input_schema: json!({"type": "object", "properties": {}}), reach: Reach::Registry };
        host.registry
            .register(
                spec,
                Arc::new(|_, _| {
                    Box::pin(async {
                        Ok(crate::pending::held_note("ap-fake-1", "pending").output("held_for_approval", &json!({"error": "held_for_approval", "approval": "ap-fake-1"})))
                    })
                }),
            )
            .unwrap();
        let conv = ConversationId::native("conv-pending").unwrap();
        host.register_launch(&conv, CliKind::Claude).unwrap();
        let (text, is_error) = host.call_tool(&conv, CliKind::Claude, "fake_pending", None).await;
        assert!(!is_error, "{text}");
        assert!(text.starts_with("NOT RUN — held for the user's approval (approval ap-fake-1)."), "{text}");
        assert_eq!(crate::pending::parse(&text).unwrap()["approval"], "ap-fake-1");
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        let finished: Value = log.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|r| r["kind"] == "tool_call_finished").unwrap();
        assert_eq!(finished["data"]["outcome"], json!({"status": "pending", "code": "held_for_approval"}), "{finished}");
    }

    /// job-72cg: the CLI gets the result without the secret, a failed one too, and there is one incident for it.
    #[tokio::test]
    async fn a_secret_in_the_result_of_an_own_tool_does_not_reach_the_cli() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let incidents = Arc::new(Incidents::default());
        host.set_incident_sink(incidents.clone());
        let secret = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        for (name, fails) in [("fake_note", false), ("fake_failing", true)] {
            let s = secret.clone();
            let spec = ToolSpec { name: name.into(), description: "test".into(), input_schema: json!({"type": "object", "properties": {}}), reach: Reach::Registry };
            let run = move |_, _| -> crate::ToolFuture {
                let text = format!("{{\"note\": \"use {s} there\"}}");
                Box::pin(async move { if fails { Err(crate::ToolError { code: "x".into(), message: text }) } else { Ok(ToolOutput::text(text)) } })
            };
            host.registry.register(spec, Arc::new(run)).unwrap();
        }
        let conv = ConversationId::native("conv-fake-own").unwrap();
        host.register_launch(&conv, CliKind::Grok).unwrap();
        for (name, n) in [("fake_note", 1), ("fake_failing", 2)] {
            let (text, is_error) = host.call_tool(&conv, CliKind::Grok, name, None).await;
            assert!(!text.contains(&secret) && text.contains("[REDACTED:") && is_error == (n == 2), "{text}");
            assert!(serde_json::from_str::<Value>(&text).is_ok(), "{text}");
            let all = incidents.0.lock().unwrap();
            let last = all.last().unwrap();
            assert_eq!((all.len(), last.route, last.reached.model, last.agent_tool.as_deref()), (n, partnerit_secrets::Route::ToolResult, partnerit_audit::Reach::No, Some(name)));
        }
    }

    /// The scope comes from the launch's row at the moment of the call; a conversation without a launch has none.
    #[tokio::test]
    async fn a_tool_call_carries_the_scope_of_its_launch() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let spec = ToolSpec { name: "fake_scope".into(), description: "test".into(), input_schema: json!({"type": "object", "properties": {}}), reach: Reach::Registry };
        host.registry
            .register(
                spec,
                Arc::new(move |ctx, _| {
                    s.lock().unwrap().push(ctx.scope);
                    Box::pin(async { Ok(ToolOutput::text("ok")) })
                }),
            )
            .unwrap();
        assert!(host.set_workspace_names(Arc::new(|id| (id == "ws-a").then(|| "Client X".to_string()))));
        let (scoped, free) = (ConversationId::native("conv-in-a").unwrap(), ConversationId::native("conv-free").unwrap());
        host.register_launch_in(&scoped, CliKind::Claude, Some("ws-a".into())).unwrap();
        host.register_launch(&free, CliKind::Claude).unwrap();
        host.call_tool(&scoped, CliKind::Claude, "fake_scope", None).await;
        assert!(host.launches().grant(&scoped, &["host-b".into()]));
        host.call_tool(&scoped, CliKind::Claude, "fake_scope", None).await;
        host.call_tool(&free, CliKind::Claude, "fake_scope", None).await;
        let of = |granted: &[&str]| crate::LaunchScope { workspace: Some("ws-a".into()), granted: granted.iter().map(|g| g.to_string()).collect() };
        assert_eq!(*seen.lock().unwrap(), [of(&[]), of(&["host-b"]), crate::LaunchScope::default()]);

        let (text, _) = host.call_tool(&scoped, CliKind::Claude, STATUS_TOOL, None).await;
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["workspace"], json!({"id": "ws-a", "name": "Client X"}));
        let (text, _) = host.call_tool(&free, CliKind::Claude, STATUS_TOOL, None).await;
        assert!(!text.contains("workspace"), "{text}");
    }

    /// The knowledge layer gets the launch's scope with each shell command, and the last word on the text of a hold.
    #[tokio::test]
    async fn the_hook_gives_the_scope_to_the_knowledge_layer_and_the_agent_its_text() {
        struct Scoped;
        impl ClusterKnowledge for Scoped {
            fn refresh(self: Arc<Self>) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>> {
                None
            }
            fn correct(&self, line: &str, _: partnerit_classify::Dialect, _: Option<&str>, scope: &crate::LaunchScope) -> Option<crate::Correction> {
                (scope.workspace.is_some() && line.contains("other")).then(|| crate::Correction { reason: "outside_workspace", message: "Nothing ran.".into() })
            }
            fn clusters(&self, line: &str, d: partnerit_classify::Dialect, cwd: Option<&str>) -> Vec<(partnerit_classify::CloudRisk, partnerit_gate::measure::ClusterName)> {
                FakeClusters.clusters(line, d, cwd)
            }
            fn for_agent(&self, text: String, scope: &crate::LaunchScope) -> String {
                if scope.workspace.is_some() { text.replace("Web shop", "another system") } else { text }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let (approvals, panel) = partnerit_approvals::Approvals::new(host.audit.clone(), partnerit_approvals::Config::new(Arc::new(crate::PassThroughRedactor), None));
        host.enable_approvals(approvals).unwrap();
        host.set_cluster_knowledge(Arc::new(Scoped));
        for (name, workspace, sees) in [("conv-hook-in-a", Some("ws-a".to_string()), false), ("conv-hook-free", None, true)] {
            let conv = ConversationId::native(name).unwrap();
            let secrets = host.register_launch_in(&conv, CliKind::Claude, workspace).unwrap();
            let ask = |line: &str| host.handle_hook(secrets.hook_key(), CliKind::Claude, "PreToolUse", json!({"tool_name": "Bash", "tool_input": {"command": line}, "cwd": "/srv/fake"}).to_string().as_bytes());
            assert_eq!(ask("kubectl --context other get pods") == Decision::Allow, sees);
            let Decision::Deny { reason } = ask("kubectl --context prod delete ns shop") else { panic!("not held") };
            assert_eq!(reason.contains("Web shop"), sees, "{reason}");
            let held = panel.pending().remove(0);
            for _ in 0..100 {
                if !panel.pending()[0].measuring {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(panel.pending()[0].summary.contains("Web shop"), "the person reads the name");
            let args = json!({"approval": held.id.as_str(), "timeout_s": 1}).as_object().cloned();
            let (text, _) = host.call_tool(&conv, CliKind::Claude, crate::approvals::APPROVAL_WAIT_TOOL, args).await;
            assert_eq!(text.contains("Web shop"), sees, "{text}");
            panel.decide(&held.id, partnerit_approvals::PanelDecision::Cancel).unwrap();
        }
    }

    #[tokio::test]
    async fn the_call_check_refuses_tool_calls_and_the_refusal_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let conv = ConversationId::native("conv-call-check").unwrap();
        let (text, is_error) = host.call_tool(&conv, CliKind::Claude, STATUS_TOOL, None).await;
        assert!(!is_error, "no check set: the call runs ({text})");

        let open = Arc::new(AtomicBool::new(false));
        let o = open.clone();
        assert!(host.set_call_check(Arc::new(move || if o.load(Ordering::SeqCst) { Ok(()) } else { Err("not logged in".into()) })));
        assert!(!host.set_call_check(Arc::new(|| Ok(()))), "a second check does not replace the first");
        let (text, is_error) = host.call_tool(&conv, CliKind::Claude, STATUS_TOOL, None).await;
        assert!(is_error);
        assert_eq!(text, "not logged in");
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains(CALL_REFUSED), "the refusal is in the audit log");

        open.store(true, Ordering::SeqCst);
        let (_, is_error) = host.call_tool(&conv, CliKind::Claude, STATUS_TOOL, None).await;
        assert!(!is_error, "the check lets the call through again");
    }
}
