//! The application's services in the program `partnerit-core`: the audit writer, the MCP host with its tools and its socket, the
//! approvals service with the approval panel, the password endpoint, the SSH layer, the registry of hosts and systems,
//! the `bd` tool and the agent launches. [`Services`] owns them.
//!
//! Lifecycle (the plan: the login gates all work, and its end ends every session):
//! - created only when work may start (a login, or the standalone work mode), once the pseudo-terminals of the process
//!   are connected (`pty_host.rs`); nothing listens before that;
//! - stopped and dropped when the login ends (logout, revocation, end of the offline time: the gate's "end every
//!   session" hook) and when the window closes ([`Services::stop_blocking`]), in this order: open password questions
//!   are answered with a cancel and pending holds are withdrawn as cancelled by the application; the MCP socket stops
//!   (its open connections are cut, so no agent can start a new call); every agent launch ends (its program is killed,
//!   its credentials stop working, its directory is removed); every display session ends (`display.rs`); every web
//!   session ends (`web.rs`: its open questions
//!   cancelled, its views closed, its browser closed, its profile removed; the web depends on nothing of the SSH
//!   layer); every VNC session ends (its open question cancelled, its
//!   views closed, its tunnel closed: `vnc.rs`), before the SSH sessions, because the tunnels are `ssh` processes of the
//!   SSH layer; every SSH session ends; every console of a device ends (`console.rs`); every RDP session ends (its open questions cancelled, its views closed, its
//!   drive directory removed: `rdp.rs`); the sockets' directories are removed and the host with its tools, the registry and the Beads handle are dropped;
//! - created again at the next login.
//!
//! The audit writer is the exception: it is kept for the life of the process (per device id), because it holds an
//! exclusive lock on its file and a tool call still finishing after a logout could otherwise make the next login's
//! open fail. Its records carry the user of each login. The incident store is kept the same way (it is the file of the
//! incidents inbox, and an incident can arrive from a call that is still finishing).
//!
//! Synchronisation (work package 5.5, `sync.rs`): at the start, after the registry and the `bd` tool, the queue of the
//! device is opened, the feeder is opened on it (before anything is uploaded), and the feeder's loop and the uploader
//! start on their own threads; the sink chain `QueueSink(queue, store)` is set on the MCP host and the SSH manager. At
//! the stop it comes after the SSH sessions ended (their closing records are then in the audit log): the feeder takes
//! the last records, the uploader gets a few seconds to send what is waiting, both stop, and unsent items stay in the
//! queue for the next login of the same device. The development build without login and the standalone work mode (no queue, no uploader, status
//! `disabled`) do not synchronise.
//!
//! Data directory: the one of the work mode in force (`settings::data_dir_for`): the server mode keeps the directory it
//! always had, the standalone mode records everything in its subdirectory `standalone/`.
//!
//! Every tool call first asks the login gate (the host's call check): without a valid ticket it is refused.
//!
//! The knowledge base (`partnerit-kb`, through `partnerit-feed`) is opened at `<data directory>/kb/` after the registry, like it
//! released between logins; its change list and the registry's are sources of the feeder (`kb`, `registry`). The
//! knowledge tools for agents (`partnerit-kb-tools`: `kb_collect`, `kb_system`, `kb_search`, `kb_note`, `kb_fact`, `kb_retract`, `kb_add_system`, `kb_add_host`, `kb_merge_hosts`, `kb_targets`, `kb_add_cluster`, `kb_add_cloud_account`, `kb_set_scope`, and the digest after a
//! connect) are registered after the incident sink is set, with the window's knowledge base, registry, Beads handle,
//! audit writer and sink; without the registry or the knowledge base they are absent (one log line). The layer is kept
//! in [`Running::knowledge`] for the view's settings (`kb_view.rs`), which also sends `kb_changed` while the services
//! run. A connect that records a new host asks the server about it and sends `registry_host_observed` (see
//! `registry.rs`).
//!
//! Files: the audit log is `<data directory>/audit/<device id>.jsonl` (one file per device id, because a file's
//! device must not change), the incident store `<data directory>/incidents/<device id>.json`, the queue
//! `<data directory>/sync/<device id>/queue` and the feeder's cursors `<data directory>/sync/<device id>/feed`. The registry of hosts and systems is `<data directory>/systems/`, the Beads databases are
//! below `<data directory>/beads/`. The password socket is `<runtime directory>/askpass/askpass.sock`, the MCP socket
//! of the agents `<runtime directory>/mcp/app.sock`, the launch directories `<runtime directory>/launches/`, the RDP
//! drive directories `<runtime directory>/rdp/` and the known RDP certificates `<data directory>/rdp/known_certificates`,
//! the web profiles and downloads `<runtime directory>/web/` and the known web certificates
//! `<data directory>/web/known_certificates`,
//! where the runtime directory is the one the program is given ([`ServicesConfig::runtime_dir`]).

use crate::agents::{Agents, ProcessId};
use crate::pty_host::{Manager, Terminals};
use crate::error::ApiError;
use crate::gate::{refusal_for_agent, Gate};
use crate::holds::{EndedHoldView, HoldViews, SessionLists};
use crate::mode::{self, Isolation};
use crate::prompts::{Choice, PromptsView, Typed, WindowPrompts};
use crate::sync::{SyncParts, SyncRun, SyncView};
use partnerit_approvals::{Approvals, ApprovalId, Config as ApprovalsConfig, Operator, Panel, PanelDecision, Status};
use crate::tools_status::{self, StartFailure, ToolsStatus};
use partnerit_audit::{Context, CoreContext, Event, HeldMenu, SystemClock, Writer, WriterConfig};
use partnerit_mcp::{Host, HostConfig, HostEvent, PeerCheck, ServerHandle};
use partnerit_ssh::askpass::{AskpassConfig, AskpassService};
use partnerit_ssh::audit::AskpassAudit;
use partnerit_secrets::{IncidentSink, IncidentStore};
use partnerit_ssh::{SshManager, SshSettings};
use partnerit_sync::Queue;
use partnerit_feed::partnerit_kb::Kb;
use partnerit_systems::Registry;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;
use crate::rt;
use crate::ui::{self, QuestionQueue, UiPort};

/// Longest wait for the user on one question of `ssh` or `su`.
const ASK_TIMEOUT: Duration = Duration::from_secs(120);
/// Longest time the end of the SSH sessions may take when the login ends.
const END_LIMIT: Duration = Duration::from_secs(20);
/// Longest time the end of the agent launches may take when the login ends.
const AGENTS_END_LIMIT: Duration = Duration::from_secs(15);
/// How long the next login waits for the registry of the previous one to be released (its lock file is held until
/// the last handle is gone; the connection tasks of the MCP socket drop theirs shortly after they are aborted).
const REGISTRY_RELEASE: Duration = Duration::from_secs(3);
/// The tool whose success makes the registry observe the session's host evidence.
const CONNECT_TOOL: &str = "tmux_ssh_connect";
/// The tools whose success means a session logged in: after one of them the knowledge layer records the way in.
const LOGIN_TOOLS: [&str; 5] = ["tmux_ssh_connect", "tmux_rdp_connect", "tmux_vnc_connect", "tmux_web_open", "tmux_console_connect"];
/// The audit record of "end all" on this core ([`Services::end_all_work`]).
pub const CORE_ENDED_ALL: &str = "core_ended_all";
/// The audit record kind of a change of the work mode.
pub const WORK_MODE_CHANGED: &str = "work_mode_changed";
/// The audit record kinds of an update of the window started from the window (job-q59c, `core_update_record`).
pub const APP_UPDATE_STARTED: &str = "app_update_started";
pub const APP_UPDATE_FAILED: &str = "app_update_failed";
/// Device id of the development build without login (it has no ticket).
const DEV_DEVICE: &str = "device-development";
/// Device id of the standalone work mode (it has no ticket either); its records live in their own data directory.
const STANDALONE_DEVICE: &str = "device-standalone";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The services of one login.
pub struct Running {
    /// The agents' requests for the person's own sessions and their questions (`handover.rs`).
    pub handover: Arc<crate::handover::HandOver>,
    /// The RDP layer (`rdp.rs`): the manager of the agents' RDP sessions, the window's questions and the views.
    pub rdp: Arc<crate::rdp::RdpLayer>,
    /// The VNC layer (`vnc.rs`): the manager of the agents' VNC sessions, the window's question and the views.
    pub vnc: Arc<crate::vnc::VncLayer>,
    /// The consoles of devices over Telnet and serial ports (`console.rs`).
    pub console: Arc<crate::console::ConsoleLayer>,
    /// The web layer (`web.rs`): the manager of the agents' web sessions, the window's questions and the views.
    pub web: Arc<crate::web::WebLayer>,
    /// The display sessions (`display.rs`): the desktops of programs with a graphical interface when the window is
    /// not on this computer.
    pub display: Arc<crate::display::DisplayLayer>,
    /// The agents' `tmux_display_*` tools on the display sessions (`partnerit-display-tools`).
    pub display_tools: Arc<partnerit_display_tools::DisplayManager>,
    /// Read by the self-test (direct tool call, the tools offered); the agents and the socket hold their own handles.
    pub host: Arc<Host>,
    pub ssh: Arc<SshManager>,
    pub agents: Arc<Agents>,
    /// The registry of hosts and systems; `None` when it could not be opened (then the `bd` tool is absent too). Read
    /// by the self-test now and by the naming dialog of the next work package.
    pub systems: Option<Arc<Registry>>,
    /// The knowledge base; `None` when it could not be opened. Used by the attach command (`registry.rs`).
    pub kb: Option<Arc<Kb>>,
    /// The Beads databases; `None` when the bundled `bd` or the data root is not usable. Used by the deletion of a system
    /// (`registry.rs`) to remove the system's database.
    pub beads: Option<partnerit_beads::Beads>,
    /// The knowledge layer of the agents' tools (settings of the collection); `None` when the registry or the knowledge
    /// base is not open.
    pub knowledge: Option<Arc<partnerit_kb_tools::KnowledgeLayer>>,
    /// Sends the `kb_changed` event when the knowledge base changes.
    kb_watcher: Option<tokio::task::JoinHandle<()>>,
    /// Records the way in (an access entry) of every session after an agent's successful connect.
    connection_recorder: Option<tokio::task::JoinHandle<()>>,
    /// The discoveries of Kubernetes contexts that still run ([`Running::discover_contexts`]).
    discoveries: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// The MCP socket; taken (and so stopped) first when the services stop.
    server: Mutex<Option<ServerHandle>>,
    pub mcp_dir: PathBuf,
    panel: Arc<Panel>,
    /// The held commands as the page sees them, pending and ended (`holds.rs`).
    holds: Arc<HoldViews>,
    prompts: Arc<WindowPrompts>,
    askpass_dir: PathBuf,
    watcher: tokio::task::JoinHandle<()>,
    /// Records the hosts of successful SSH connects in the registry.
    observer: Option<tokio::task::JoinHandle<()>>,
    /// Sends the `sessions` event when the list of sessions changes.
    sessions_watcher: tokio::task::JoinHandle<()>,
    audit: Arc<Writer>,
    incidents: Arc<IncidentStore>,
    /// The questions about the prompts that were blocked for a suspected secret (`secret_prompts.rs`).
    pub secret_prompts: Arc<crate::secret_prompts::WindowSecretPrompts>,
    /// The synchronisation, or why it did not start (shown in its status).
    sync: Result<Arc<SyncRun>, String>,
    /// Sends the `sync` event when the status changes.
    sync_watcher: tokio::task::JoinHandle<()>,
    /// Refreshes the systems this core's hosts are attached to (`registry_refresh.rs`); only in the server mode, with a login and a running synchronisation.
    registry_refresh: Option<tokio::task::JoinHandle<()>>,
    /// The standalone work mode: the status of the synchronisation is `disabled`.
    standalone: bool,
    /// The logged-in user whose `Login` record was written; the `Logout` record names the same user. `None` without
    /// a login (the standalone mode, the development build): neither record is written then.
    login_user: Option<String>,
    /// The latest hosts a connect recorded (what `registry_host_observed` said), for `registry_hosts_observed`: the
    /// event is sent once, and a window that was away reads them back.
    observed: Mutex<Vec<crate::registry::LookupView>>,
    /// The latest systems agents created, for `registry_systems_observed`.
    added_systems: Mutex<Vec<crate::registry::SystemHead>>,
    /// The latest merges of host records in this login, whoever made them, for `registry_hosts_merged` ([`crate::host_merge`]).
    merged: Mutex<Vec<crate::host_merge::MergedView>>,
}

impl Running {
    /// Looks for the Kubernetes contexts, the AWS profiles and the Azure subscriptions and the Google Cloud projects of this machine in the files that changed, beside whatever called it:
    /// names and addresses, without contact with a cluster or an account (`partnerit_kb_tools::kube`, `::aws`).
    pub(crate) fn discover_contexts(&self) {
        let Some(layer) = self.knowledge.clone().filter(|l| l.has_kube() || l.has_cloud()) else { return };
        let mut running = lock(&self.discoveries);
        running.retain(|d| !d.is_finished());
        running.push(rt::spawn(async move {
            layer.discover_contexts(partnerit_kb_tools::Asker::Core).await;
            layer.discover_profiles(partnerit_kb_tools::Asker::Core).await;
        }));
    }

    /// Remembers a host a connect recorded (see [`crate::registry::keep_observed`]).
    pub(crate) fn note_observed(&self, view: crate::registry::LookupView) {
        crate::registry::keep_observed(&mut lock(&self.observed), view);
    }

    /// The latest hosts a connect recorded in this login, oldest first.
    pub(crate) fn observed(&self) -> Vec<crate::registry::LookupView> {
        lock(&self.observed).clone()
    }

    /// The host was deleted: a window that was away must not be told about it.
    pub(crate) fn forget_observed(&self, host: &str) {
        lock(&self.observed).retain(|v| v.host_id != host);
    }

    pub(crate) fn note_system(&self, head: crate::registry::SystemHead) {
        crate::registry::keep_system(&mut lock(&self.added_systems), head);
    }

    pub(crate) fn added_systems(&self) -> Vec<crate::registry::SystemHead> {
        lock(&self.added_systems).clone()
    }

    pub(crate) fn note_merged(&self, view: crate::host_merge::MergedView) {
        crate::host_merge::keep(&mut lock(&self.merged), view);
    }

    pub(crate) fn merged_hosts(&self) -> Vec<crate::host_merge::MergedView> {
        lock(&self.merged).clone()
    }

    pub fn incident_store(&self) -> &Arc<IncidentStore> {
        &self.incidents
    }

    /// Where an incident is written: through the queue of the synchronisation when it runs, and into the store.
    pub(crate) fn incident_sink(&self) -> Arc<dyn IncidentSink> {
        match &self.sync {
            Ok(run) => run.sink.clone(),
            Err(_) => self.incidents.clone(),
        }
    }

    pub fn audit(&self) -> &Arc<Writer> {
        &self.audit
    }

    pub fn sync_run(&self) -> Option<&Arc<SyncRun>> {
        self.sync.as_ref().ok()
    }

    /// The status of the synchronisation; without it (it did not start, or the development build) the reason.
    pub fn sync_view(&self) -> SyncView {
        sync_view_of(&self.sync, self.standalone)
    }

    /// The CLI of the agent launch of the window that runs the conversation with this identifier.
    pub fn launch_cli(&self, conversation: &str) -> Option<&'static str> {
        self.agents.cli_of_conversation(conversation)
    }
}

fn sync_view_of(sync: &Result<Arc<SyncRun>, String>, standalone: bool) -> SyncView {
    if standalone {
        return SyncView::disabled();
    }
    match sync {
        Ok(run) => run.view(),
        Err(why) if why.is_empty() => SyncView::stopped(),
        Err(why) => SyncView {
            problems: vec![crate::sync::Problem { kind: "start", stream: None, detail: why.clone() }],
            state: "problem",
            ..SyncView::stopped()
        },
    }
}

/// Adjustments only the window's self-test build makes (`selftest_tools.rs`); every field is `None` otherwise.
#[derive(Clone, Default)]
pub struct TestHooks {
    /// The self-test's `ssh`: nothing of the owner's SSH configuration, keys or known hosts.
    pub adjust_ssh: Option<Arc<dyn Fn(&mut SshSettings) + Send + Sync>>,
    /// A shorter wait for an agent launch's guard.
    pub adjust_guard_wait: Option<Arc<dyn Fn(&mut Duration) + Send + Sync>>,
    /// The self-test's own conversations (shown as such in the sessions panel).
    pub test_conversation: Option<crate::agents::TestConversation>,
}

/// What the services are made with.
pub struct ServicesConfig {
    /// The person's side: the page of the window.
    pub ui: Arc<dyn UiPort>,
    pub gate: Arc<Gate>,
    /// The pseudo-terminals of this process (`pty_host.rs`) the SSH layer and the agent launches run their terminals in.
    pub manager: Arc<Manager>,
    /// The data directory of the work mode in force (`settings::data_dir_for`).
    pub data_dir: PathBuf,
    /// The runtime directory ([`runtime_dir`]).
    pub runtime_dir: PathBuf,
    /// Where the bundle keeps its resources (the bundled `bd`), when known.
    pub resource_dir: Option<PathBuf>,
    /// The program's own executable (`partnerit_ssh::askpass_mode::own_exe`), read once at start: the program `ssh`
    /// runs in askpass mode for the password endpoint, and the only executable that endpoint answers
    /// (`partnerit_ssh::AskpassConfig::program`); also the program the agents' launch files run with the subcommands
    /// `mcp-bridge` and `hook-bridge`, and the only executable the agents' socket answers (`partnerit_mcp::PeerCheck`).
    /// It replaces the separate helpers `partnerit-askpass`, `partnerit-mcp-bridge` and `partnerit-hook-bridge`.
    pub program: PathBuf,
    /// The core these services run in, named in `data.context.core` of every audit record ([`crate::core_identity`]).
    pub core: CoreContext,
    /// The standalone work mode: no login, no server, no synchronisation.
    pub standalone: bool,
    pub hooks: TestHooks,
    /// The `kubectl` of this machine and its kubeconfig files. `None`: the services know no Kubernetes context. The program
    /// `partnerit-core` fills it in from its environment; a test must not read the files of the account it runs under.
    pub kube: Option<partnerit_kb_tools::KubeSetup>,
}

/// The owner of the services (managed by Tauri as `Arc<Services>`).
pub struct Services {
    ui: Arc<dyn UiPort>,
    /// This owner, for the tasks that need it later (the announcement of a new host).
    me: Weak<Services>,
    manager: Arc<Manager>,
    resource_dir: Option<PathBuf>,
    program: PathBuf,
    core: CoreContext,
    hooks: TestHooks,
    kube: Option<partnerit_kb_tools::KubeSetup>,
    gate: Arc<Gate>,
    /// Everything the application records goes below it: the data directory of the work mode in force.
    data_dir: PathBuf,
    runtime_dir: PathBuf,
    /// The standalone work mode: no login, no server, no synchronisation.
    standalone: bool,
    /// Set when the user may work, cleared when the login ends; a start that finds it cleared does nothing.
    wanted: AtomicBool,
    /// The application is ending ([`Services::end_blocking`]): nothing starts the services again.
    closing: AtomicBool,
    /// How the login that is starting the services came about (the `Login` record says which); read and cleared by
    /// the start. Nothing noted means the start from the stored login.
    next_login_method: Mutex<Option<&'static str>>,
    /// Serialises starting and stopping.
    lifecycle: tokio::sync::Mutex<()>,
    running: Mutex<Option<Arc<Running>>>,
    /// The audit writer, kept for the process (see the module documentation).
    audit: Mutex<Option<(String, Arc<Writer>)>>,
    /// The incident store, kept for the process like the audit writer (per device id).
    incidents: Mutex<Option<(String, Arc<IncidentStore>)>>,
    /// The queue of the last login, to wait for its release before the next one opens it (its lock file is held
    /// until the last handle is gone).
    last_queue: Mutex<Weak<Queue>>,
    /// The last password socket, for the self-test's check that nothing was left.
    #[allow(dead_code)] // read only by the self-test build
    last_socket: Mutex<Option<PathBuf>>,
    /// The bundled `bd`, verified once per process (hashing it takes a while); the error text when it failed.
    bd: tokio::sync::Mutex<Option<Result<partnerit_beads::VerifiedBd, String>>>,
    /// Every agent program the window started, for the self-test's check that none is left.
    started_agents: Arc<Mutex<Vec<ProcessId>>>,
    /// The registry of the last login, to wait for its release before the next one opens it.
    last_registry: Mutex<Weak<Registry>>,
    /// The knowledge base of the last login, released like the registry.
    last_kb: Mutex<Weak<Kb>>,
    /// Why the last start of the tools failed (`tools_status.rs`); cleared by a start that succeeds and when the login ends.
    failure: Mutex<Option<StartFailure>>,
    /// A start the page can see is in progress (the first one of a login, or a retry the user asked for).
    starting: AtomicBool,
    /// The state last sent to the page, so that the event goes out only when it changes.
    last_status: Mutex<Option<ToolsStatus>>,
    /// The connects the person started from the window (`attempts.rs`), to cancel them.
    attempts: crate::attempts::Attempts,
    /// Whether a window is attached, and the steps refused because none was (`crate::operator`). For the life of the
    /// process: the list waits for the window that attaches next.
    operator: Arc<Operator>,
    /// Where the window of the current link is, for the desktop of the programs the core starts (`display.rs`). For the
    /// life of the process.
    link: Arc<crate::display::CurrentLink>,
    /// Display sessions are switched on (the core's `display` setting).
    display_enabled: AtomicBool,
    /// New web sessions run their browser on the window's computer unless asked otherwise (the core's `web_local`).
    web_local: AtomicBool,
    /// The core's way to the attached window, for the browsers of local web sessions (`partnerit-web-tools`' `local.rs`).
    web_window: OnceLock<Arc<dyn partnerit_web_tools::WindowLink>>,
}

/// The runtime directory of this application: the password socket's directory and the core's socket (`core/`) go there.
pub fn runtime_dir(iso: Isolation, user: &str) -> PathBuf {
    let temp = std::env::temp_dir();
    match iso {
        Isolation::Private { selftest } => temp.join(mode::private_dir_name(selftest, user)),
        Isolation::User => match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            Some(d) => PathBuf::from(d).join("partnerit"),
            None => temp.join(format!("partnerit-run-{}", mode::safe_user(user))),
        },
    }
}

/// The stores whose change lists the feeder reads (each absent when it could not be opened).
struct FeedStores {
    beads: Option<partnerit_beads::Beads>,
    kb: Option<Arc<Kb>>,
    registry: Option<Arc<Registry>>,
}

/// Why a store of the window could not be opened: another process holds it (a failure of the start), or anything else
/// (the store is then absent and the tools that need it are not offered).
enum OpenError {
    Locked(String),
    Other(String),
}

/// How long the person's "try again" waits for the audit log's answer; the event `tools-status` brings a later one.
const AUDIT_RETRY_WAIT: Duration = Duration::from_secs(5);

/// Opens the audit log of `device` below `data_dir`. A log another process holds is `audit_locked`; every other
/// failure is `audit_unwritable`.
fn open_audit(data_dir: &Path, device: &str, core: &CoreContext) -> Result<Writer, StartFailure> {
    let dir = data_dir.join("audit");
    create_private_dir(&dir).map_err(|e| StartFailure::new(tools_status::AUDIT_UNWRITABLE, format!("the audit directory {} could not be created: {e}", dir.display())))?;
    let path = dir.join(format!("{}.jsonl", file_name_of(device)));
    Writer::open_for_core(&path, WriterConfig { device_id: device.to_string() }, core.clone(), Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock))
        .map_err(|e| StartFailure::from_audit(&path, &e))
}

/// A safe file name for a device id.
fn file_name_of(device: &str) -> String {
    let s: String = device.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(80).collect();
    if s.is_empty() {
        "device".into()
    } else {
        s
    }
}

/// Why the services end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The login ended.
    Login(partnerit_auth::EndReason),
    /// The core program stops.
    CoreStopped,
}

impl Ending {
    /// What the records of the closed sessions say ("session closed: ...").
    fn text(self) -> &'static str {
        match self {
            Ending::Login(reason) => end_text(reason),
            Ending::CoreStopped => "core_stopped",
        }
    }

    /// The reason of the `logout` record (`partnerit_audit::Event::Logout`).
    fn logout_reason(self) -> &'static str {
        match self {
            Ending::Login(reason) => end_code(reason),
            Ending::CoreStopped => "core_stopped",
        }
    }

    /// The code of a desktop view's end (the table in `desktop_view.rs`).
    fn view_code(self) -> &'static str {
        match self {
            Ending::Login(_) => "login_ended",
            Ending::CoreStopped => "core_stopped",
        }
    }
}

/// The text the agent gets for an `EndReason` in the SSH records ("session closed: ...").
fn end_text(reason: partnerit_auth::EndReason) -> &'static str {
    use partnerit_auth::EndReason as R;
    match reason {
        R::Logout => "the user logged out",
        R::Revoked => "the user's access was revoked",
        R::OfflineGrace => "the server could not be reached for too long",
        R::ExpiredNoRefresh => "the login expired",
    }
}

/// The code of the `logout` record for an `EndReason`.
fn end_code(reason: partnerit_auth::EndReason) -> &'static str {
    use partnerit_auth::EndReason as R;
    match reason {
        R::Logout => "user",
        R::Revoked => "revoked",
        R::OfflineGrace => "offline_grace",
        R::ExpiredNoRefresh => "expired",
    }
}

impl Services {
    /// `data_dir` is the directory of the work mode in force (`settings::data_dir_for`).
    pub fn new(config: ServicesConfig) -> Arc<Services> {
        let ServicesConfig { ui, gate, manager, data_dir, runtime_dir, resource_dir, program, core, standalone, hooks, kube } = config;
        let operator = {
            let ui = ui.clone();
            Operator::new(Arc::new(move || ui.attached()), Arc::new(partnerit_secrets::AuditRedactor))
        };
        Arc::new_cyclic(|me| Services {
            operator,
            ui,
            me: me.clone(),
            manager,
            resource_dir,
            program,
            core,
            hooks,
            kube,
            gate,
            data_dir,
            runtime_dir,
            standalone,
            wanted: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            next_login_method: Mutex::new(None),
            lifecycle: tokio::sync::Mutex::new(()),
            running: Mutex::new(None),
            audit: Mutex::new(None),
            incidents: Mutex::new(None),
            last_queue: Mutex::new(Weak::new()),
            last_socket: Mutex::new(None),
            bd: tokio::sync::Mutex::new(None),
            started_agents: Arc::new(Mutex::new(Vec::new())),
            last_registry: Mutex::new(Weak::new()),
            last_kb: Mutex::new(Weak::new()),
            failure: Mutex::new(None),
            starting: AtomicBool::new(false),
            last_status: Mutex::new(None),
            attempts: Default::default(),
            link: Arc::new(crate::display::CurrentLink::default()),
            display_enabled: AtomicBool::new(true),
            web_local: AtomicBool::new(false),
            web_window: OnceLock::new(),
        })
    }

    /// Whether new web sessions run their browser on the window's computer unless asked otherwise: the core's
    /// `web_local` setting (off by default) until a window tells its own choice (`core_web_local_set`). A change
    /// applies to the services that run now and to those that start later; sessions that are open stay where they are.
    pub fn set_web_local(&self, on: bool) {
        self.web_local.store(on, Ordering::SeqCst);
        if let Some(r) = self.running() {
            r.web.mgr.set_web_local(on);
        }
    }

    /// The current value of the switch (see [`Services::set_web_local`]).
    pub fn web_local(&self) -> bool {
        self.web_local.load(Ordering::SeqCst)
    }

    /// Connects the core's way to the attached window (the browsers of local web sessions), once.
    pub fn set_web_window(&self, link: Arc<dyn partnerit_web_tools::WindowLink>) {
        let _ = self.web_window.set(link);
    }

    /// Where the window of the current link is (`display.rs`); the core's program sets it each time a window links.
    pub fn link(&self) -> &Arc<crate::display::CurrentLink> {
        &self.link
    }

    /// Switches display sessions on or off (on by default). Takes effect at the next start of the services.
    pub fn set_display_enabled(&self, enabled: bool) {
        self.display_enabled.store(enabled, Ordering::SeqCst);
    }

    /// The agent programs the window started that are still running (the self-test's report).
    pub fn agent_processes_alive(&self) -> Vec<u32> {
        lock(&self.started_agents).iter().filter(|p| p.alive()).map(|p| p.pid).collect()
    }

    /// How many agent programs the window has started (self-test).
    #[allow(dead_code)] // used only by the self-test build
    pub fn agent_processes_started(&self) -> usize {
        lock(&self.started_agents).len()
    }

    /// The runtime directory (sockets, launch directories).
    #[allow(dead_code)] // used only by the self-test build
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    /// The tab of `terminal` is closing (`tab`), or the person ends the agent of a terminal that has no tab: when it is an
    /// agent's, its launch ends first. `programs` is the person's decision about the programs on its display session.
    pub async fn close_agent_terminal(&self, terminal: &str, programs: Option<crate::display::programs::Decision>, tab: bool) {
        let by = if tab { partnerit_mcp::EndedBy::TabClosed } else { partnerit_mcp::EndedBy::PersonEnded };
        if let Some(r) = self.running() {
            r.agents.close_terminal(terminal, programs, by).await;
        }
    }

    /// The bundled `bd`, located and verified on the first call (on a blocking thread: it hashes the file).
    async fn verified_bd(&self) -> Result<partnerit_beads::VerifiedBd, String> {
        let mut slot = self.bd.lock().await;
        if let Some(r) = slot.as_ref() {
            return r.clone();
        }
        let resource_dir = self.resource_dir.clone();
        let r = rt::spawn_blocking(move || partnerit_beads::VerifiedBd::locate(resource_dir.as_deref()).map_err(|e| e.to_string()))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        *slot = Some(r.clone());
        r
    }

    /// Opens the registry of hosts and systems, waiting (bounded) for the previous login's handle to be released.
    async fn open_registry(&self) -> Result<Arc<Registry>, OpenError> {
        let dir = self.data_dir.join("systems");
        create_private_dir(&dir).map_err(|e| OpenError::Other(format!("{}: {e}", dir.display())))?;
        let deadline = tokio::time::Instant::now() + REGISTRY_RELEASE;
        loop {
            match Registry::open(&dir) {
                Ok(r) => {
                    let r = Arc::new(r);
                    *lock(&self.last_registry) = Arc::downgrade(&r);
                    return Ok(r);
                }
                Err(partnerit_systems::Error::Locked { .. }) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e @ partnerit_systems::Error::Locked { .. }) => return Err(OpenError::Locked(e.to_string())),
                Err(e) => return Err(OpenError::Other(e.to_string())),
            }
        }
    }

    /// Opens the knowledge base, waiting (bounded) for the previous login's handle to be released.
    async fn open_kb(&self) -> Result<Arc<Kb>, OpenError> {
        let dir = self.data_dir.join("kb");
        create_private_dir(&dir).map_err(|e| OpenError::Other(format!("{}: {e}", dir.display())))?;
        let deadline = tokio::time::Instant::now() + REGISTRY_RELEASE;
        loop {
            match Kb::open(&dir) {
                Ok(k) => {
                    let k = Arc::new(k);
                    *lock(&self.last_kb) = Arc::downgrade(&k);
                    return Ok(k);
                }
                Err(partnerit_feed::partnerit_kb::Error::Locked { .. }) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e @ partnerit_feed::partnerit_kb::Error::Locked { .. }) => return Err(OpenError::Locked(e.to_string())),
                Err(e) => return Err(OpenError::Other(e.to_string())),
            }
        }
    }

    /// The server address of the login, if known. None in the standalone work mode.
    pub fn server_url(&self) -> Option<String> {
        self.gate.server_url()
    }

    /// The standalone work mode: nothing may talk to the server.
    pub fn is_standalone(&self) -> bool {
        self.standalone
    }

    /// The device id of the records of a run without a ticket.
    fn local_device(&self) -> String {
        if self.standalone { STANDALONE_DEVICE } else { DEV_DEVICE }.to_string()
    }

    /// The data directory (the login's ticket file is there).
    /// The core these services run in.
    pub fn core(&self) -> &CoreContext {
        &self.core
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Opens the queue of the device, waiting (bounded) for the previous login's handle to be released.
    async fn open_queue(&self, dir: &Path) -> Result<Arc<Queue>, String> {
        create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let deadline = tokio::time::Instant::now() + REGISTRY_RELEASE;
        loop {
            match Queue::open(dir) {
                Ok(q) => {
                    let q = Arc::new(q);
                    *lock(&self.last_queue) = Arc::downgrade(&q);
                    return Ok(q);
                }
                Err(partnerit_sync::Error::Locked(_)) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => return Err(format!("the queue {} could not be opened: {e}", dir.display())),
            }
        }
    }

    /// The incident store of the device (`<data directory>/incidents/<device id>.json`), opened once per process.
    fn incident_store_for(&self, device: &str, audit: &Arc<Writer>) -> Result<Arc<IncidentStore>, String> {
        let mut slot = lock(&self.incidents);
        if let Some((d, s)) = slot.as_ref() {
            if d == device {
                return Ok(s.clone());
            }
        }
        let dir = self.data_dir.join("incidents");
        create_private_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join(format!("{}.json", file_name_of(device)));
        let store = Arc::new(IncidentStore::open(&path, Some(audit.clone())).map_err(|e| e.to_string())?);
        let ui = self.ui.clone();
        let weak = Arc::downgrade(&store);
        store.set_listener(move || {
            if let Some(store) = weak.upgrade() {
                crate::inbox::emit(&*ui, &store);
            }
        });
        *slot = Some((device.to_string(), store.clone()));
        Ok(store)
    }

    /// The Beads databases on the bundled `bd`, with their root under the data directory, for the `bd` tool, the Issues view
    /// and the synchronisation. Their absence is one log line.
    async fn open_beads(&self, systems: Option<&Arc<Registry>>, user: Option<String>) -> Option<partnerit_beads::Beads> {
        if systems.is_none() {
            eprintln!("[PartnerIT] the bd tool is not offered: the registry of hosts and systems is not open");
            return None;
        }
        let bd = match self.verified_bd().await {
            Ok(bd) => bd,
            Err(e) => {
                eprintln!("[PartnerIT] the bd tool is not offered: the bundled bd could not be verified ({e})");
                return None;
            }
        };
        let actor = user.clone().unwrap_or_else(|| "partnerit".to_string());
        let beads = match partnerit_beads::Beads::new(partnerit_beads::Config::new(self.data_dir.join("beads"), actor), bd) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[PartnerIT] the bd tool is not offered: the Beads data root could not be prepared ({e})");
                return None;
            }
        };
        // The window's issue panel is told after every write (the tool's, the person's, the synchronisation's): `issues.rs`.
        let ui = self.ui().clone();
        beads.set_change_hook(move |revision| crate::ui::emit(&*ui, crate::issues::EVENT, serde_json::json!({ "revision": revision })));
        Some(beads)
    }

    /// The services of the current login, if they run.
    pub fn running(&self) -> Option<Arc<Running>> {
        lock(&self.running).clone()
    }

    /// Like [`Services::running`], as the page's error.
    pub fn require(&self) -> Result<Arc<Running>, ApiError> {
        self.running().ok_or_else(|| self.not_running())
    }

    /// The error of a command that needs the services while they do not run: `tools_failed` with the reason when the
    /// start failed (so nothing runs unguarded and the page can say why), `services_stopped` otherwise.
    pub fn not_running(&self) -> ApiError {
        match lock(&self.failure).as_ref() {
            Some(f) => tools_status::refusal(f),
            None => ApiError::new("services_stopped"),
        }
    }

    /// The state of the tools (`tools_status.rs`).
    pub fn tools_status(&self) -> ToolsStatus {
        let running = self.running();
        let status = tools_status::status_of(
            running.is_some(),
            self.starting.load(Ordering::SeqCst),
            lock(&self.failure).as_ref(),
            self.wanted.load(Ordering::SeqCst),
        );
        ToolsStatus { audit: running.and_then(|r| r.audit.failure()), ..status }
    }

    /// Sends the state of the tools to the page when it differs from the one sent last.
    fn publish_tools_status(&self) {
        // Read and sent under the lock: the audit writer's thread publishes too, and an older state must not be the last one sent.
        let mut last = lock(&self.last_status);
        let status = self.tools_status();
        if last.as_ref() != Some(&status) {
            ui::emit(&*self.ui, tools_status::EVENT, &status);
            *last = Some(status);
        }
    }

    /// The login gate's check, for the command `tools_retry`.
    pub fn gate_may_start_work(&self) -> Result<(), ApiError> {
        self.gate.may_start_work()?;
        Ok(())
    }

    /// Starts the tools again at the user's request (the other process may have exited) and returns the new state.
    /// When they run already, only an audit log that cannot be written is tried again.
    pub async fn retry_tools(&self) -> ToolsStatus {
        self.start_attempt(true).await;
        if let Some(r) = self.running() {
            partnerit_audit::blocking(|| r.audit.retry_now(AUDIT_RETRY_WAIT));
        }
        self.tools_status()
    }

    /// Like [`Services::require`], after the login gate (the commands of the inbox and the synchronisation, like those
    /// of the audit view, are refused without a valid login).
    pub fn require_login(&self) -> Result<Arc<Running>, ApiError> {
        self.gate.may_start_work()?;
        self.require()
    }

    /// The person's side, for the events of the commands in other modules.
    pub fn ui(&self) -> &Arc<dyn UiPort> {
        &self.ui
    }

    pub(crate) fn attempts(&self) -> &crate::attempts::Attempts {
        &self.attempts
    }

    /// Who the user is in the audit records of their own actions (the sessions panel's pause, resume, disconnect).
    pub fn user_label(&self) -> String {
        self.gate.account().map(|(user, _)| user).unwrap_or_else(|| "user".to_string())
    }

    /// The audit log of the logged-in user on this workstation (`<data directory>/audit/<device id>.jsonl`), for the
    /// audit view. It asks the same gate as the other commands and does not need the services: the file is readable
    /// between the login and the start of the services, and after they stop. The file may not exist yet.
    pub fn audit_path(&self) -> Result<PathBuf, ApiError> {
        self.gate.may_start_work()?;
        let device = match self.gate.account() {
            Some((_, device)) => device,
            None if self.gate.allows_all() => self.local_device(),
            None => return Err(ApiError::new("login_required")),
        };
        Ok(self.data_dir.join("audit").join(format!("{}.jsonl", file_name_of(&device))))
    }

    /// Writes the record `work_mode_changed` (`{"from":"server","to":"standalone"}`) to the audit log of the mode that is
    /// being left, so that the manager sees in the log of the server mode that the workstation left it. The kind is
    /// open (like every kind the models do not name); the server takes any kind. Without a login in the server mode
    /// the device of the log is not known, and nothing is written.
    pub fn record_work_mode_change(&self, from: &str, to: &str) -> Result<(), String> {
        let (user, device) = match self.gate.account() {
            Some((user, device)) => (Some(user), device),
            None if self.gate.allows_all() => (None, self.local_device()),
            None => return Err("nobody is logged in, so the device of the audit log is not known".into()),
        };
        let audit = self.audit_for(&device).map_err(|f| f.detail)?;
        let ctx = Context { user_id: user, ..Context::default() };
        let data = json!({ "from": from, "to": to });
        audit.append(&ctx, Event::Unknown { kind: WORK_MODE_CHANGED.into(), data }).map(|_| ()).map_err(|e| e.to_string())
    }

    /// Writes `app_update_started` or `app_update_failed` (`kind`) with `data` (`{from, to, method, detail?}`: versions,
    /// the update's method and, on a failure, its reason; never a credential) to the current audit log, the way
    /// [`Self::record_work_mode_change`] does. The window asks its local core for it (`core_update_record`).
    pub fn record_app_update(&self, kind: &str, data: Value) -> Result<(), String> {
        if kind != APP_UPDATE_STARTED && kind != APP_UPDATE_FAILED {
            return Err(format!("{kind} is not an update record"));
        }
        let (user, device) = match self.gate.account() {
            Some((user, device)) => (Some(user), device),
            None if self.gate.allows_all() => (None, self.local_device()),
            None => return Err("nobody is logged in, so the device of the audit log is not known".into()),
        };
        let audit = self.audit_for(&device).map_err(|f| f.detail)?;
        let ctx = Context { user_id: user, ..Context::default() };
        audit.append(&ctx, Event::Unknown { kind: kind.into(), data }).map(|_| ()).map_err(|e| e.to_string())
    }

    /// The sequence number of the last record the writer of `path` appended, when this process has that writer (so the
    /// audit view can tell that nothing is new without reading the file).
    pub fn audit_head(&self, path: &Path) -> Option<u64> {
        lock(&self.audit).as_ref().filter(|(_, w)| w.path() == path).map(|(_, w)| w.head().last_seq)
    }

    /// The login that comes next is an interactive one (the browser), not a restored one.
    pub fn note_interactive_login(&self) {
        *lock(&self.next_login_method) = Some("interactive");
    }

    /// The login that comes next was handed over by another core of the same user (single sign-on), not typed.
    pub fn note_delegated_login(&self) {
        *lock(&self.next_login_method) = Some("delegated");
    }

    /// The method of the login record that comes now; reading it clears it, so the next start is a stored one.
    fn take_login_method(&self) -> &'static str {
        lock(&self.next_login_method).take().unwrap_or("stored")
    }

    /// Writes `login` to the audit log of the device when the services of a login have started, before the
    /// synchronisation uploads it. The interactive login, a login handed over by another core and the start from the stored login come here; `method`
    /// tells which. Nothing is written without a login (the standalone mode, the development build).
    fn record_login(&self, running: &Running) {
        let Some(user) = running.login_user.clone() else { return };
        let method = self.take_login_method();
        let ctx = Context { user_id: Some(user), ..Context::default() };
        if let Err(e) = running.audit.append(&ctx, Event::Login { method: Some(method.into()) }) {
            eprintln!("[PartnerIT] the login record could not be written: {e}");
        }
    }

    /// The user may work: a start that follows will create the services.
    pub fn want(&self) {
        self.wanted.store(true, Ordering::SeqCst);
        self.publish_tools_status();
    }

    /// Creates the services when they are wanted, the login gate lets work start and the core is ready. Harmless to
    /// call again (a renewal calls it every few minutes: after a failure it tries again, but says nothing new while
    /// the reason stays the same).
    pub async fn start(&self) {
        self.start_attempt(false).await;
    }

    /// One attempt to create the services. `explicit` is the user's retry: the page then sees `starting` meanwhile.
    async fn start_attempt(&self, explicit: bool) {
        let _turn = self.lifecycle.lock().await;
        if self.closing.load(Ordering::SeqCst) || !self.wanted.load(Ordering::SeqCst) || self.running().is_some() || self.gate.may_start_work().is_err() {
            return;
        }
        let core = match self.manager.core_now() {
            Ok(core) => core,
            Err(e) => {
                eprintln!("[PartnerIT] the tools are not started: the PartnerIT core is not ready ({})", e.code);
                return;
            }
        };
        let failed_before = lock(&self.failure).is_some();
        if explicit || !failed_before {
            self.starting.store(true, Ordering::SeqCst);
            self.publish_tools_status();
        }
        let result = self.create(core).await;
        self.starting.store(false, Ordering::SeqCst);
        match result {
            Ok(running) => {
                *lock(&self.failure) = None;
                *lock(&self.running) = Some(running.clone());
                self.publish_tools_status();
                self.record_login(&running);
                emit_prompts(&*self.ui, running.prompts.view());
                running.holds.emit(&*self.ui);
                ui::questions(&*self.ui, QuestionQueue::Rdp, running.rdp.prompts.view());
                ui::questions(&*self.ui, QuestionQueue::Vnc, running.vnc.prompts.view());
                ui::questions(&*self.ui, QuestionQueue::Console, running.console.prompts.view());
                ui::questions(&*self.ui, QuestionQueue::Web, running.web.prompts.view());
                ui::emit(&*self.ui, crate::secret_prompts::EVENT, running.secret_prompts.view());
                crate::sessions::emit(&self.ui, crate::sessions::rows_of(&running));
                ui::emit(&*self.ui, crate::display::EVENT, running.display.list());
                ui::emit(&*self.ui, crate::sync::EVENT, running.sync_view());
                crate::inbox::emit(&*self.ui, running.incident_store());
            }
            Err(failure) => {
                let previous = lock(&self.failure).replace(failure.clone());
                if previous.as_ref() != Some(&failure) {
                    eprintln!("[PartnerIT] the tools could not be started: {failure}");
                    self.record_start_failure(&failure);
                }
                self.publish_tools_status();
            }
        }
    }

    /// Records a failed start as the audit record `tools_start_failed` when the audit log is open (the failure came after
    /// it was opened). When the audit log itself is the problem there is no audit: the log line printed by the caller
    /// is the record.
    fn record_start_failure(&self, failure: &StartFailure) {
        let Some((_, writer)) = lock(&self.audit).clone() else { return };
        let user = self.gate.account().map(|(user, _)| user);
        let data = json!({ "code": failure.code, "detail": failure.detail });
        let event = Event::Unknown { kind: tools_status::START_FAILED_KIND.into(), data };
        if let Err(e) = writer.append(&Context { user_id: user, ..Context::default() }, event) {
            eprintln!("[PartnerIT] the record of the failed start could not be written: {e}");
        }
    }

    fn audit_for(&self, device: &str) -> Result<Arc<Writer>, StartFailure> {
        let mut slot = lock(&self.audit);
        if let Some((d, w)) = slot.as_ref() {
            if d == device {
                return Ok(w.clone());
            }
        }
        let writer = Arc::new(open_audit(&self.data_dir, device, &self.core)?);
        let me = self.me.clone();
        writer.on_failure_change(move || {
            if let Some(services) = me.upgrade() {
                services.publish_tools_status();
            }
        });
        *slot = Some((device.to_string(), writer.clone()));
        Ok(writer)
    }

    async fn create(&self, core: Arc<Terminals>) -> Result<Arc<Running>, StartFailure> {
        let (user, device) = match self.gate.account() {
            Some((user, device)) => (Some(user), device),
            None if self.gate.allows_all() => (None, self.local_device()),
            None => return Err(StartFailure::from("no login".to_string())),
        };
        let audit = self.audit_for(&device)?;
        let incidents = self.incident_store_for(&device, &audit)?;
        incidents.hold_evidence();

        let host = Host::new(HostConfig { app_version: partnerit_link::VERSION.into(), user_id: user.clone() }, audit.clone());
        let check = self.gate.checker();
        host.set_call_check(Arc::new(move || check().map_err(|e| refusal_for_agent(&e))));

        let secret_prompts = {
            let ui = self.ui.clone();
            crate::secret_prompts::WindowSecretPrompts::attach(&host, incidents.clone(), audit.clone(), move |view| ui::emit(&*ui, crate::secret_prompts::EVENT, view))
        };

        self.operator.set_audit(Some((audit.clone(), user.clone())));
        let mut approvals_config = ApprovalsConfig::new(Arc::new(partnerit_secrets::AuditRedactor), user.clone());
        approvals_config.operator = self.operator.clone();
        let (approvals, panel) = Approvals::new(audit.clone(), approvals_config);
        host.enable_approvals(approvals.clone()).map_err(|e| format!("approval_wait: {e:?}"))?;
        let panel = Arc::new(panel);

        let ui = self.ui.clone();
        let prompts = Arc::new(WindowPrompts::new(move |view| emit_prompts(&*ui, view)));
        prompts.set_operator(self.operator.clone());
        let askpass_dir = self.runtime_dir.join("askpass");
        let askpass = AskpassService::start(
            AskpassConfig { dir: askpass_dir.clone(), program: self.program.clone(), ask_timeout: ASK_TIMEOUT },
            prompts.clone(),
            Arc::new(AskpassAudit::new(audit.clone(), user.clone())),
        )
        .map_err(|e| format!("the password endpoint {}: {e}", askpass_dir.display()))?;
        *lock(&self.last_socket) = Some(askpass.socket_path().to_path_buf());

        let mut settings = SshSettings::from_environment();
        settings.user_id = user.clone();
        if let Some(adjust) = &self.hooks.adjust_ssh {
            adjust(&mut settings);
        }
        let ssh = SshManager::new(core.client.clone(), askpass, audit.clone(), settings);
        ssh.set_approvals(approvals.clone());
        partnerit_ssh::register_tools(host.registry(), &ssh).map_err(|e| format!("the SSH tools: {e:?}"))?;

        // The agents' requests for the person's own sessions (`handover.rs`, job-w646.4): one tool for every protocol,
        // dispatched to the families added here (SSH here; RDP, VNC and web below, with their layers).
        let handover = crate::handover::HandOver::new(audit.clone(), user.clone(), self.ui.clone());
        handover.set_operator(self.operator.clone());
        let ssh_persons: Arc<dyn partnerit_tool_common::person::PersonSessions> = ssh.clone();
        handover.add_family(Arc::downgrade(&ssh_persons));
        crate::handover::register_tool(host.registry(), &handover).map_err(|e| format!("the tool session_request: {e:?}"))?;

        // RDP (work package 2.3, `rdp.rs`): the same approvals as SSH; the incident sink is set below with SSH's.
        let rdp = {
            let ui = self.ui.clone();
            let settings = crate::rdp::settings(&self.runtime_dir, &self.data_dir, user.clone());
            Arc::new(crate::rdp::RdpLayer::new(audit.clone(), settings, move |view| ui::questions(&*ui, QuestionQueue::Rdp, view))?)
        };
        rdp.prompts.set_operator(self.operator.clone());
        rdp.mgr.set_approvals(approvals.clone());
        // The person's own RDP sessions (job-w646.5) answer `session_request` too.
        let rdp_persons: Arc<dyn partnerit_tool_common::person::PersonSessions> = rdp.mgr.clone();
        handover.add_family(Arc::downgrade(&rdp_persons));
        partnerit_rdp_tools::register_tools(host.registry(), &rdp.mgr).map_err(|e| format!("the RDP tools: {e:?}"))?;

        // Web (work package 8.3, `web.rs`): the same approvals; the incident sink is set below with SSH's. The manager
        // sweeps the profiles that earlier runs left (a killed window leaves them) when it is made.
        let web = {
            let ui = self.ui.clone();
            let mut settings = crate::web::settings(&self.runtime_dir, &self.data_dir, user.clone());
            settings.web_local = self.web_local.load(Ordering::SeqCst);
            let layer = crate::web::WebLayer::new(audit.clone(), settings, move |view| ui::questions(&*ui, QuestionQueue::Web, view))?;
            if let Some(link) = self.web_window.get() {
                layer.mgr.local_browsers().set_link(link.clone());
            }
            Arc::new(layer)
        };
        web.prompts.set_operator(self.operator.clone());
        {
            let ui = self.ui.clone();
            web.mgr.set_download_listener(Arc::new(move |session, d| {
                ui::emit(&*ui, crate::files::DOWNLOAD_EVENT, serde_json::json!({ "session": session, "id": d.id, "name": d.name, "size": d.size }));
            }));
        }
        web.mgr.set_approvals(approvals.clone());
        // A panel reachable only through an SSH host (`via`, job-vygv): the SSH layer opens the tunnel, as for VNC.
        #[cfg(unix)]
        web.mgr.set_tunnels(Arc::new(crate::web_tunnel::SshTunnels(ssh.clone())));
        partnerit_web_tools::register_tools(host.registry(), &web.mgr).map_err(|e| format!("the web tools: {e:?}"))?;
        // The person's own web sessions for `session_request` (`web_person.rs`, job-w646.6).
        let web_persons: Arc<dyn partnerit_tool_common::person::PersonSessions> = web.mgr.clone();
        handover.add_family(Arc::downgrade(&web_persons));

        // VNC (work package 3.3, `vnc.rs`): the same approvals as SSH and RDP; a remote server is reached through a tunnel
        // the SSH layer opens (`via`); the incident sink is set below with SSH's.
        let vnc = {
            let ui = self.ui.clone();
            let settings = crate::vnc::settings(user.clone());
            Arc::new(crate::vnc::VncLayer::new(audit.clone(), settings, move |view| ui::questions(&*ui, QuestionQueue::Vnc, view)))
        };
        vnc.prompts.set_operator(self.operator.clone());
        vnc.mgr.set_approvals(approvals.clone());
        #[cfg(unix)]
        vnc.mgr.set_tunnels(ssh.clone());
        // The person's own VNC sessions (job-w646.5) answer `session_request` too.
        let vnc_persons: Arc<dyn partnerit_tool_common::person::PersonSessions> = vnc.mgr.clone();
        handover.add_family(Arc::downgrade(&vnc_persons));
        partnerit_vnc_tools::register_tools(host.registry(), &vnc.mgr).map_err(|e| format!("the VNC tools: {e:?}"))?;

        // The consoles of devices (`console.rs`): terminals of the core's own server, as the SSH sessions are.
        let console = {
            let ui = self.ui.clone();
            let settings = crate::console::settings(user.clone());
            Arc::new(crate::console::ConsoleLayer::new(core.pty.clone(), core.client.clone(), audit.clone(), settings, move |view| ui::questions(&*ui, QuestionQueue::Console, view)))
        };
        console.prompts.set_operator(self.operator.clone());
        console.mgr.set_approvals(approvals.clone());
        let console_persons: Arc<dyn partnerit_tool_common::person::PersonSessions> = console.mgr.clone();
        handover.add_family(Arc::downgrade(&console_persons));
        partnerit_console::tools::register_tools(host.registry(), &console.mgr).map_err(|e| format!("the console tools: {e:?}"))?;

        // The display sessions (`display.rs`), in the private runtime directory; the sweep removes what a killed core
        // left. The agent launches take their conversation's display from it, and the `tmux_display_*` tools of the
        // agents (`partnerit-display-tools`) work on it with the same approvals as the other tools; the incident sink
        // is set below with SSH's.
        let display = {
            let source: Option<Arc<dyn partnerit_display::RfbSource>> =
                self.display_enabled.load(Ordering::SeqCst).then(|| Arc::from(partnerit_display::platform_source()));
            crate::display::DisplayLayer::new(self.ui.clone(), self.link.clone(), source, self.runtime_dir.join("display"))
        };
        let display_tools = {
            let backend = Arc::new(crate::display::ToolBackend::new(display.clone(), self.manager.clone(), self.gate.clone()));
            partnerit_display_tools::DisplayManager::new(audit.clone(), backend, partnerit_display_tools::DisplaySettings { user_id: user.clone(), ..Default::default() })
        };
        display_tools.set_approvals(approvals.clone());
        partnerit_display_tools::register_tools(host.registry(), &display_tools).map_err(|e| format!("the display tools: {e:?}"))?;

        // The registry of hosts and systems, and the `bd` tool on it. Either may be missing; the other tools still work.
        let systems = match self.open_registry().await {
            Ok(r) => {
                if let Err(e) = r.set_own_instance(&core_ref(&self.core).instance) {
                    eprintln!("[PartnerIT] the registry does not know this core: {e}");
                }
                Some(r)
            }
            Err(OpenError::Locked(e)) => return Err(StartFailure::store_locked("the registry of hosts and systems", e)),
            Err(OpenError::Other(e)) => {
                eprintln!("[PartnerIT] the registry of hosts and systems could not be opened: {e}");
                None
            }
        };
        let beads = self.open_beads(systems.as_ref(), user.clone()).await;
        let kb = match self.open_kb().await {
            Ok(k) => Some(k),
            Err(OpenError::Locked(e)) => return Err(StartFailure::store_locked("the knowledge base", e)),
            Err(OpenError::Other(e)) => {
                eprintln!("[PartnerIT] the knowledge base could not be opened: {e}");
                None
            }
        };
        if let (Some(b), Some(r)) = (beads.clone(), systems.clone()) {
            // A move of issues or a change of a prefix that a stop interrupted is finished or undone before anything else uses the databases.
            let (kb, by) = (kb.clone(), user.clone().unwrap_or_else(|| "partnerit".to_string()));
            let _ = crate::rt::spawn_blocking(move || crate::host_move::recover(&b, &r, kb.as_deref(), &by)).await;
        }
        if let (Some(kb), Some(r)) = (kb.clone(), systems.clone()) {
            // Before the synchronisation, which would send what a deletion left behind.
            let _ = crate::rt::spawn_blocking(move || crate::left_behind::settle(&r, &kb)).await;
        }
        let observer = systems.as_ref().map(|s| observe_connects(&self.me, &host, &ssh, s, core_ref(&self.core)));
        let kb_beads = beads.clone();
        let beads_store = beads.clone();

        // The synchronisation, then the sink chain of the incident routes: the queue first, then the store with its audit
        // record. Without a login (the development build) or when the synchronisation cannot start, the store alone.
        let sync = match (&user, self.gate.server_url()) {
            (Some(_), Some(server_url)) => self.start_sync(&device, server_url, &audit, FeedStores { beads, kb: kb.clone(), registry: systems.clone() }, incidents.clone()).await,
            (Some(_), None) => Err("the server address is not known".to_string()),
            (None, _) => Err(String::new()),
        };
        if let Err(why) = &sync {
            if !why.is_empty() {
                eprintln!("[PartnerIT] the synchronisation did not start: {why}");
            }
        }
        let sink: Arc<dyn IncidentSink> = match &sync {
            Ok(run) => run.sink.clone(),
            Err(_) => incidents.clone(),
        };
        if let Ok(run) = &sync {
            secret_prompts.set_sink(run.sink.clone());
        }
        host.set_incident_sink(sink.clone());
        ssh.set_incident_sink(sink.clone());
        rdp.mgr.set_incident_sink(sink.clone());
        vnc.mgr.set_incident_sink(sink.clone());
        console.mgr.set_incident_sink(sink.clone());
        display_tools.set_incident_sink(sink.clone());
        web.mgr.set_incident_sink(sink.clone());
        // After the sink, so that the incident of a refused secret reaches the server too (job-pxv3). The feeder reads the
        // journals of the same databases (a clone shares them).
        if let (Some(b), Some(r)) = (&beads_store, &systems) {
            if let Err(e) = partnerit_beads::tool::register_tools_reporting(host.registry(), b.clone(), partnerit_systems::AgentRegistry::new(r.clone()), sink.clone(), user.clone()) {
                eprintln!("[PartnerIT] the bd tool is not offered: {e}");
            }
        }

        // The knowledge tools of the agents (and the digest after a connect). They need the registry and the knowledge
        // base; the Beads handle is optional (the layer then says the issue databases are not available).
        let knowledge = match (&kb, &systems) {
            (Some(kb), Some(systems)) => {
                match partnerit_kb_tools::register_tools(host.registry(), kb.clone(), &ssh, partnerit_systems::AgentRegistry::new(systems.clone()), kb_beads, audit.clone(), sink) {
                    Ok(layer) => {
                        // The layer records a new host while the connect runs (its `knowledge` field), before the
                        // observer below sees the connect finish; it announces the host, the observer then finds it known.
                        layer.set_core(core_ref(&self.core));
                        let launches = Arc::downgrade(&host);
                        layer.set_launch_scopes(Arc::new(move |who| launches.upgrade().map(|h| h.launches().scope(who)).unwrap_or_default()));
                        if let Some(setup) = &self.kube {
                            layer.set_kube(setup.clone());
                            // The AWS and Azure files are read where the kubeconfig files are: a build that discovers nothing for
                            // kubectl reads no file of the person for aws or az either.
                            layer.set_aws(partnerit_kb_tools::AwsSetup::following(setup, |k| std::env::var_os(k)));
                            layer.set_azure(partnerit_kb_tools::AzureSetup::following(setup, |k| std::env::var_os(k)));
                            layer.set_gcp(partnerit_kb_tools::GcpSetup::following(setup, |k| std::env::var_os(k)));
                        }
                        // The pre-tool hook corrects a kubectl command without a context and names the cluster of a held one.
                        let names = systems.clone();
                        host.set_workspace_names(Arc::new(move |id| {
                            let tree = names.workspace_tree();
                            tree.effective(id).and_then(|w| tree.name(w)).map(str::to_string)
                        }));
                        host.set_cluster_knowledge(Arc::new(partnerit_kb_tools::ClusterGuide(layer.clone())));
                        let me = self.me.clone();
                        layer.on_new_host(Arc::new(move |host| announce_recorded(&me, host)));
                        let me = self.me.clone();
                        layer.on_new_system(Arc::new(move |system| crate::registry::announce_new_system(&me, &system)));
                        let me = self.me.clone();
                        layer.on_hosts_joined(Arc::new(move |joined| crate::host_merge::announce_joined(&me, joined)));
                        // What an earlier run of the core could not finish (a missing `bd`, a crash).
                        layer.move_issues_in_background();
                        // The RDP, VNC and web sessions: the tools find their hosts too, and the Windows collectors run
                        // through an RDP session's worker.
                        crate::kb_sources::attach(&layer, &rdp.mgr, &vnc.mgr, &web.mgr, &console.mgr);
                        // A panel reachable only inside a cluster (`kubernetes`, job-kps7): the layer runs the port-forward
                        // with the linked context, under the cluster rules of an agent's kubectl command.
                        // The rows of their sessions show the forwards' restarts and failures (job-kti1).
                        let watch = crate::tunnel_watch::TunnelWatch::on(&audit);
                        web.mgr.set_kube_tunnels(crate::web_kube::forwards(&layer, &watch));
                        // A panel on a private AWS host (`aws_ssm`, job-m9st): the layer runs the Session Manager port
                        // forward with the linked profile, under the account rules of PartnerIT's aws commands.
                        web.mgr.set_ssm_tunnels(crate::web_ssm::forwards(&layer, &watch));
                        // A panel on a private Compute Engine instance (`gcp_iap`, job-3ie8): the layer runs the IAP TCP
                        // forward in the linked project, under the account rules of PartnerIT's gcloud commands.
                        web.mgr.set_iap_tunnels(crate::web_iap::forwards(&layer, &watch));
                        // A panel on a private Azure VM (`azure_bastion`, job-jh8v): the layer runs the Azure Bastion
                        // tunnel in the linked subscription, under the account rules of PartnerIT's az commands.
                        web.mgr.set_bastion_tunnels(crate::web_bastion::forwards(&layer, &watch));
                        Some(layer)
                    }
                    Err(e) => {
                        eprintln!("[PartnerIT] the knowledge tools are not offered: {e}");
                        None
                    }
                }
            }
            _ => {
                eprintln!("[PartnerIT] the knowledge tools are not offered: the registry of hosts and systems or the knowledge base is not open");
                None
            }
        };
        // The workspace gate: the question before an agent of one workspace works on a host of another. The managers hold it,
        // so it holds them weakly. Set before the MCP socket is there, so before any agent can call a tool.
        {
            let sessions = crate::workspace_gate::OpenSessions { ssh: Arc::downgrade(&ssh), rdp: Arc::downgrade(&rdp.mgr), vnc: Arc::downgrade(&vnc.mgr), web: Arc::downgrade(&web.mgr), console: Arc::downgrade(&console.mgr) };
            let (me, registry, reached) = (self.me.clone(), systems.as_ref().map(Arc::downgrade), core_ref(&self.core));
            let recorded = Box::new(move |h: &partnerit_systems::Host| {
                if let Some(registry) = registry.as_ref().and_then(Weak::upgrade) {
                    record_reach(&registry, h, &reached);
                }
                announce_recorded(&me, h.clone());
            });
            let gate = crate::workspace_gate::WindowGate::new(&host, systems.clone(), Box::new(sessions), handover.clone(), audit.clone(), user.clone(), recorded);
            ssh.set_workspace_gate(gate.clone());
            rdp.mgr.set_workspace_gate(gate.clone());
            vnc.mgr.set_workspace_gate(gate.clone());
            web.mgr.set_workspace_gate(gate.clone());
            console.mgr.set_workspace_gate(gate.clone());
            if let Some(layer) = &knowledge {
                layer.set_workspace_gate(gate.clone());
            }
            web.prompts.set_outside(Box::new(move |who, origin| gate.outside_of_origin(who, origin)));
        }
        // The person's own SSH sessions (job-w646.3): their host is recorded at login (narrowly) and at the hand-over.
        ssh.set_person_hook(Arc::new(crate::ssh_person::PersonRecorder {
            services: self.me.clone(),
            ssh: Arc::downgrade(&ssh),
            systems: systems.as_ref().map(Arc::downgrade),
            knowledge: knowledge.as_ref().map(Arc::downgrade),
            core: core_ref(&self.core),
        }));
        let kb_watcher = kb.as_ref().map(|kb| crate::kb_view::watch(self.ui.clone(), kb));
        let connection_recorder = knowledge.as_ref().map(|layer| record_connections(&host, layer));

        // The MCP socket of the agents, in its own 0700 directory. Only this program's own executable, run as the
        // bridge subcommands, may connect (the peer check, as in the test driver); a program that cannot be found
        // makes every agent start fail with a clear error.
        create_private_dir(&self.runtime_dir).map_err(|e| format!("{}: {e}", self.runtime_dir.display()))?;
        if !self.program.is_file() {
            eprintln!("[PartnerIT] the program {} is missing; agents cannot be started", self.program.display());
        }
        let mcp_dir = self.runtime_dir.join("mcp");
        let server = partnerit_mcp::serve(host.clone(), &mcp_dir, PeerCheck { program: Some(self.program.clone()) })
            .map_err(|e| format!("the MCP socket in {}: {e}", mcp_dir.display()))?;
        let mut guard_wait = crate::agents::GUARD_WAIT;
        if let Some(adjust) = &self.hooks.adjust_guard_wait {
            adjust(&mut guard_wait);
        }
        let agents = Agents::new(
            self.ui.clone(),
            host.clone(),
            core.client.clone(),
            server.socket_path().to_path_buf(),
            self.runtime_dir.clone(),
            self.program.clone(),
            self.started_agents.clone(),
            guard_wait,
            self.hooks.test_conversation.clone(),
        );
        agents.set_displays(display.clone());
        {
            let agents = Arc::downgrade(&agents);
            display.wire(crate::display::programs::Wiring {
                manager: self.manager.clone(),
                audit: audit.clone(),
                user: user.clone(),
                agent_terminal: Box::new(move |c| agents.upgrade().and_then(|a| a.terminal_of(c))),
            });
        }
        if let Some(registry) = &systems {
            agents.set_registry(registry.clone());
        }
        if let Some(layer) = knowledge.clone() {
            agents.set_core_instructions(Box::new(move |scope| layer.start_text(scope)));
        }
        // The end of a launch returns the person's sessions handed to its conversation (job-w646.3) and closes its open
        // requests, which ends their questions (`handover.rs`).
        agents.set_person_sessions(vec![
            Arc::downgrade(&ssh_persons),
            Arc::downgrade(&rdp_persons),
            Arc::downgrade(&vnc_persons),
            Arc::downgrade(&web_persons),
            Arc::downgrade(&console_persons),
        ]);
        {
            // The question names the asking conversation as the sessions rows name a holder: its CLI and its tab.
            let agents = Arc::downgrade(&agents);
            handover.set_asker(Arc::new(move |c| agents.upgrade().map(|a| crate::sessions::holder_view(&a, c))));
        }

        // The held commands as the page sees them: each names its agent the same way (`holds.rs`, job-7qhx.15).
        let holds = {
            let (ssh, rdp, vnc, web, console) = (Arc::downgrade(&ssh), Arc::downgrade(&rdp), Arc::downgrade(&vnc), Arc::downgrade(&web), Arc::downgrade(&console));
            let lists = move || SessionLists {
                ssh: ssh.upgrade().map(|m| m.list()).unwrap_or_default(),
                rdp: rdp.upgrade().map(|l| l.mgr.list()).unwrap_or_default(),
                vnc: vnc.upgrade().map(|l| l.mgr.list()).unwrap_or_default(),
                web: web.upgrade().map(|l| l.mgr.list()).unwrap_or_default(),
                console: console.upgrade().map(|l| l.mgr.list()).unwrap_or_default(),
            };
            let agents = Arc::downgrade(&agents);
            Arc::new(HoldViews::new(panel.clone(), Box::new(lists), Arc::new(move |c| agents.upgrade().map(|a| crate::sessions::holder_view(&a, c)))))
        };
        {
            // The end of a launch cancels its pending holds: nobody is left to use a decision.
            let holds = holds.clone();
            let display_tools = Arc::downgrade(&display_tools);
            agents.on_conversation_end(Box::new(move |conversation, asker| {
                holds.agent_ended(conversation, asker);
                if let Some(t) = display_tools.upgrade() {
                    t.release(conversation, "the agent ended");
                }
            }));
        }
        let watcher = {
            let ui = self.ui.clone();
            let holds = holds.clone();
            let mut changes = panel.subscribe();
            rt::spawn(async move {
                while changes.changed().await.is_ok() {
                    holds.emit(&*ui);
                }
            })
        };
        let sessions_watcher = crate::sessions::watch(self.ui.clone(), &host, &ssh, &rdp, &vnc, &web, &console.mgr, &agents, systems.as_ref());
        let sync_watcher = {
            let ui = self.ui.clone();
            let sync = sync.clone();
            let standalone = self.standalone;
            rt::spawn(async move {
                let mut last: Option<SyncView> = None;
                let mut tick = tokio::time::interval(Duration::from_millis(500));
                loop {
                    tick.tick().await;
                    let view = sync_view_of(&sync, standalone);
                    if last.as_ref() != Some(&view) {
                        ui::emit(&*ui, crate::sync::EVENT, view.clone());
                        last = Some(view);
                    }
                }
            })
        };
        let registry_refresh = match (&sync, &systems, &kb) {
            (Ok(_), Some(systems), Some(kb)) => crate::registry_refresh::start(self, self.server_deletions(systems.clone(), audit.clone()), kb.clone(), &device),
            _ => None,
        };
        let running = Arc::new(Running {
            handover,
            rdp,
            vnc,
            console,
            web,
            display,
            display_tools,
            host,
            ssh,
            agents,
            systems,
            kb,
            beads: beads_store,
            knowledge,
            kb_watcher,
            connection_recorder,
            discoveries: Mutex::default(),
            server: Mutex::new(Some(server)),
            mcp_dir,
            panel,
            holds,
            prompts,
            askpass_dir,
            watcher,
            observer,
            sessions_watcher,
            audit,
            incidents,
            secret_prompts,
            sync,
            sync_watcher,
            registry_refresh,
            standalone: self.standalone,
            login_user: user,
            observed: Mutex::new(Vec::new()),
            added_systems: Mutex::new(Vec::new()),
            merged: Mutex::new(Vec::new()),
        });
        running.discover_contexts();
        Ok(running)
    }

    pub(crate) fn server_deletions(&self, registry: Arc<Registry>, audit: Arc<Writer>) -> crate::server_deleted::ServerDeletions {
        crate::server_deleted::ServerDeletions { registry, audit, ui: self.ui().clone(), by: self.user_label() }
    }

    /// Opens the queue and the feeder and starts the two threads of the synchronisation (see `sync.rs`).
    async fn start_sync(
        &self,
        device: &str,
        server_url: String,
        audit: &Arc<Writer>,
        stores: FeedStores,
        store: Arc<IncidentStore>,
    ) -> Result<Arc<SyncRun>, String> {
        let device_dir = file_name_of(device);
        let queue = self.open_queue(&self.data_dir.join("sync").join(&device_dir).join("queue")).await?;
        // The synchronisation's HTTP client is blocking, and reqwest refuses to make one on a thread inside a runtime's
        // context (the start runs on a runtime worker or in a block_on): make it with that context left.
        tokio::task::block_in_place(|| SyncRun::start(SyncParts {
            data_dir: &self.data_dir,
            device_dir,
            device_id: device.to_string(),
            server_url,
            audit_path: audit.path().to_path_buf(),
            beads: stores.beads,
            kb: stores.kb,
            deletions: stores.registry.as_ref().map(|r| self.server_deletions(r.clone(), audit.clone())),
            registry: stores.registry,
            inner_sink: store,
            queue,
        }))
    }

    /// Ends the services (the end of the login, the window closing). Bounded; call it from a thread that is not a
    /// runtime worker.
    ///
    /// The `logout` record is written after the SSH sessions ended (their closing records come first) and before the last upload.
    pub fn stop_blocking(&self, ending: Ending) {
        let (reason, logout_reason, code) = (ending.text(), ending.logout_reason(), ending.view_code());
        self.wanted.store(false, Ordering::SeqCst);
        let stopped = rt::block_on(async {
            let _turn = self.lifecycle.lock().await;
            *lock(&self.failure) = None;
            let Some(r) = lock(&self.running).take() else { return false };
            // First: the detected secrets are for the person who was signed in.
            r.incidents.drop_evidence();
            r.prompts.cancel_all();
            r.rdp.prompts.cancel_all();
            r.vnc.prompts.cancel_all();
            r.console.prompts.cancel_all();
            r.web.prompts.cancel_all();
            r.secret_prompts.cancel_all();
            let withdrawn = r.panel.cancel_all_pending();
            // The agents first, before the SSH sessions: the socket stops (its open connections are cut), then every
            // launch ends, so no agent can issue a new call while the sessions close.
            lock(&r.server).take();
            if tokio::time::timeout(AGENTS_END_LIMIT, r.agents.end_all()).await.is_err() {
                eprintln!("[PartnerIT] ending the agent launches timed out");
            }
            // The display sessions after the agents, with every program on them, also those kept from agents that ended.
            if tokio::time::timeout(END_LIMIT, r.display.end()).await.is_err() {
                eprintln!("[PartnerIT] ending the display sessions timed out");
            }
            r.display_tools.settle().await;
            // The web before SSH: its sessions are browsers of their own, but a tunnelled one's tunnel is an `ssh` process
            // of the SSH layer, which the session closes itself (with the end of the login as the reason).
            if tokio::time::timeout(END_LIMIT, r.web.end(code, reason)).await.is_err() {
                eprintln!("[PartnerIT] ending the web sessions timed out");
            }
            // VNC before SSH: a tunnel is an `ssh` process of the SSH layer, and a session that ends first closes its own
            // tunnel and records the end of the login as the reason.
            if tokio::time::timeout(END_LIMIT, r.vnc.end(code, reason)).await.is_err() {
                eprintln!("[PartnerIT] ending the VNC sessions timed out");
            }
            if tokio::time::timeout(END_LIMIT, r.ssh.end_all(reason)).await.is_err() {
                eprintln!("[PartnerIT] ending the SSH sessions timed out");
            }
            if tokio::time::timeout(END_LIMIT, r.console.end(code, reason)).await.is_err() {
                eprintln!("[PartnerIT] ending the device consoles timed out");
            }
            if tokio::time::timeout(END_LIMIT, r.rdp.end(code, reason)).await.is_err() {
                eprintln!("[PartnerIT] ending the RDP sessions timed out");
            }
            r.watcher.abort();
            r.sessions_watcher.abort();
            if let Some(w) = &r.kb_watcher {
                w.abort();
            }
            if let Some(w) = &r.connection_recorder {
                w.abort();
            }
            // Ends a `kubectl` that still runs, and releases the knowledge base and the registry.
            for d in lock(&r.discoveries).drain(..) {
                d.abort();
            }
            if let Some(o) = &r.observer {
                o.abort();
            }
            if let Some(user) = &r.login_user {
                let ctx = Context { user_id: Some(user.clone()), ..Context::default() };
                if let Err(e) = r.audit.append(&ctx, Event::Logout { reason: Some(logout_reason.into()) }) {
                    eprintln!("[PartnerIT] the logout record could not be written: {e}");
                }
            }
            // After the SSH sessions: their closing records are in the audit log now, and the feeder takes them.
            r.sync_watcher.abort();
            if let Some(t) = &r.registry_refresh {
                t.abort();
            }
            if let Ok(sync) = &r.sync {
                sync.stop();
            }
            let _ = std::fs::remove_dir_all(&r.askpass_dir);
            let _ = std::fs::remove_dir_all(&r.mcp_dir);
            // Not `remove_dir_all`: some launch directories are read-only. What stays holds credentials of a launch, so it is said.
            if let Err(e) = partnerit_agents::remove_launch_tree(&r.agents.launches_dir()) {
                eprintln!("[PartnerIT] the launch directories in {} could not be removed: {e}", r.agents.launches_dir().display());
            }
            if withdrawn > 0 {
                eprintln!("[PartnerIT] {withdrawn} held command(s) withdrawn: {reason}");
            }
            drop(r);
            // The queue's lock file is released like the registry's, when its last handle goes.
            let queue = lock(&self.last_queue).clone();
            let deadline = tokio::time::Instant::now() + REGISTRY_RELEASE;
            while queue.strong_count() > 0 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if queue.strong_count() > 0 {
                eprintln!("[PartnerIT] the synchronisation queue is still held after the services stopped");
            }
            // The registry's lock file is released when its last handle goes; the aborted tasks drop theirs shortly.
            let registry = lock(&self.last_registry).clone();
            let deadline = tokio::time::Instant::now() + REGISTRY_RELEASE;
            while registry.strong_count() > 0 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if registry.strong_count() > 0 {
                eprintln!("[PartnerIT] the registry of hosts and systems is still held after the services stopped");
            }
            let kb = lock(&self.last_kb).clone();
            let deadline = tokio::time::Instant::now() + REGISTRY_RELEASE;
            while kb.strong_count() > 0 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if kb.strong_count() > 0 {
                eprintln!("[PartnerIT] the knowledge base is still held after the services stopped");
            }
            true
        });
        self.publish_tools_status();
        if stopped {
            let ui = &*self.ui;
            emit_prompts(ui, PromptsView::default());
            ui::questions(ui, QuestionQueue::Rdp, crate::rdp_prompts::RdpPromptsView::default());
            ui::questions(ui, QuestionQueue::Vnc, crate::vnc_prompts::VncPromptsView::default());
            ui::questions(ui, QuestionQueue::Console, crate::console_prompts::ConsolePromptsView::default());
            ui::questions(ui, QuestionQueue::Web, crate::web_prompts::WebPromptsView::default());
            ui::emit(ui, crate::secret_prompts::EVENT, crate::secret_prompts::SecretPromptsView::default());
            ui::emit(ui, crate::holds::ENDED_EVENT, Vec::<EndedHoldView>::new());
            ui::approvals(ui, Vec::<HoldView>::new());
            ui::emit(ui, crate::agents::AGENTS_EVENT, Vec::<crate::agents::AgentView>::new());
            ui::emit(ui, crate::sessions::EVENT, Vec::<crate::sessions::SessionRow>::new());
            ui::emit(ui, crate::display::EVENT, Vec::<crate::display::DisplayView>::new());
            ui::emit(ui, crate::sync::EVENT, if self.standalone { SyncView::disabled() } else { SyncView::stopped() });
        }
    }

    /// The end of the core program: ends the services for good. The stop can take seconds (the last
    /// flush of the synchronisation), and the login worker may ask for the services meanwhile (every renewal does);
    /// without the mark, the start waiting for its turn would bring them back right after the end and leave a
    /// password socket and sessions behind. A stop for the end of a login needs no such mark: there
    /// the login gate refuses the start, and a new login during the stop must be able to start the services.
    pub fn end_blocking(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.stop_blocking(Ending::CoreStopped);
    }

    /// Whether a window is attached, and the refused steps (`crate::operator`).
    pub fn operator(&self) -> &Arc<Operator> {
        &self.operator
    }

    /// The window detached and no other took its place: nobody can answer what is still open, so every open question
    /// is refused (recorded, answered the safe way) and every pending hold is cancelled
    /// (`partnerit_approvals::Panel::cancel_pending_without_window`). Later ones are refused at once while no window is
    /// attached.
    pub fn operator_detached(&self) {
        if self.operator.attached() {
            return;
        }
        let Some(r) = self.running() else { return };
        r.prompts.refuse_open();
        r.rdp.prompts.refuse_open();
        r.vnc.prompts.refuse_open();
        r.console.prompts.refuse_open();
        r.web.prompts.refuse_open();
        r.handover.refuse_open();
        let cancelled = r.panel.cancel_pending_without_window();
        if cancelled > 0 {
            eprintln!("[PartnerIT] {cancelled} held command(s) cancelled: the window detached");
        }
    }

    /// "End all" on this core: ends every SSH, RDP, VNC, web, console and display session (with the programs on it) and every agent
    /// launch, cancels the pending holds, and writes `core_ended_all`. Unlike the end of the login, the services stay: the login, the MCP socket,
    /// the synchronisation and the audit log go on, and new work may start at once. `window` names the window that
    /// asked (its key and transport), for the record. Returns how many of each ended.
    pub async fn end_all_work(&self, window: Value) -> Result<Value, ApiError> {
        let _turn = self.lifecycle.lock().await;
        let Some(r) = self.running() else { return Err(ApiError::new("services_not_running")) };
        let reason = "ended by the person (end all)";
        let holds = r.panel.cancel_all_pending_ended_all();
        let agents = r.agents.views().len();
        if tokio::time::timeout(AGENTS_END_LIMIT, r.agents.end_launches()).await.is_err() {
            eprintln!("[PartnerIT] ending the agent launches timed out");
        }
        let display = tokio::time::timeout(END_LIMIT, r.display.end_sessions()).await.unwrap_or_default();
        r.display_tools.settle().await;
        // The same order as the end of the login: the web and VNC before SSH (their tunnels are ssh), RDP.
        let web = tokio::time::timeout(END_LIMIT, r.web.end_sessions("ended_all", reason)).await.unwrap_or(0);
        let vnc = tokio::time::timeout(END_LIMIT, r.vnc.end_sessions("ended_all", reason)).await.unwrap_or(0);
        let ssh = r.ssh.list().len();
        if tokio::time::timeout(END_LIMIT, r.ssh.end_all(reason)).await.is_err() {
            eprintln!("[PartnerIT] ending the SSH sessions timed out");
        }
        let rdp = tokio::time::timeout(END_LIMIT, r.rdp.end_sessions("ended_all", reason)).await.unwrap_or(0);
        let console = tokio::time::timeout(END_LIMIT, r.console.end_sessions("ended_all", reason)).await.unwrap_or(0);
        let ended = json!({ "agents": agents, "ssh": ssh, "rdp": rdp, "vnc": vnc, "web": web, "console": console, "display": display.displays, "programs": display.programs, "holds": holds });
        let ctx = Context { user_id: r.login_user.clone(), ..Context::default() };
        let data = json!({ "ended": ended, "window": window });
        if let Err(e) = r.audit.append(&ctx, Event::Unknown { kind: CORE_ENDED_ALL.into(), data }) {
            eprintln!("[PartnerIT] the {CORE_ENDED_ALL} record could not be written: {e}");
        }
        ui::emit(&*self.ui, crate::agents::AGENTS_EVENT, Vec::<crate::agents::AgentView>::new());
        crate::sessions::emit(&self.ui, crate::sessions::rows_of(&r));
        Ok(ended)
    }

    /// The hook of the login gate.
    pub fn on_end_all(&self, reason: partnerit_auth::EndReason) {
        self.stop_blocking(Ending::Login(reason));
    }

    /// The last password socket (self-test).
    #[allow(dead_code)] // used only by the self-test build
    pub fn last_socket(&self) -> Option<PathBuf> {
        lock(&self.last_socket).clone()
    }
}

/// A host the registry recorded for the first time, or the first connection of one that had been added by its address: logged and announced to the page. Called by the knowledge layer
/// (which records it while the connect runs) or, without the layer, by [`observe_connects`].
pub(crate) fn announce_recorded(services: &Weak<Services>, host: partnerit_systems::Host) {
    eprintln!("[PartnerIT] new host recorded: {}{}", host.short_id(), if host.not_connected_yet() { " (added by its address, not connected yet)" } else { "" });
    crate::registry::announce_new_host(services, host);
}

/// The core as the registry's hosts name it.
pub(crate) fn core_ref(core: &CoreContext) -> partnerit_systems::CoreRef {
    partnerit_systems::CoreRef { instance: core.instance.clone(), host: core.host.clone(), account: core.account.clone() }
}

/// Records that this core connected to the host (a first connection, or one after the refresh period, is a change).
pub(crate) fn record_reach(systems: &Registry, host: &partnerit_systems::Host, core: &partnerit_systems::CoreRef) {
    if let Err(e) = systems.record_reach(&host.id, core) {
        eprintln!("[PartnerIT] the core could not be recorded for host {}: {e}", host.short_id());
    }
}

/// After every successful connect tool of an agent ([`LOGIN_TOOLS`]) the knowledge layer records how each open session
/// came in as an access entry of its host (`partnerit_kb_tools::KnowledgeLayer::record_open_connections`); what is
/// already recorded writes nothing. A session the person opens is recorded by the code that opens it.
fn record_connections(host: &Host, layer: &Arc<partnerit_kb_tools::KnowledgeLayer>) -> tokio::task::JoinHandle<()> {
    let mut rx = host.subscribe();
    let layer = Arc::downgrade(layer);
    rt::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(HostEvent::ToolFinished { tool: Some(tool), ok: true, .. }) if LOGIN_TOOLS.contains(&tool.as_str()) => {}
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return,
            }
            let Some(layer) = layer.upgrade() else { return };
            let _ = rt::spawn_blocking(move || layer.record_open_connections()).await;
        }
    })
}

/// After every successful `tmux_ssh_connect`, the registry observes the host evidence of every session that has it
/// (observing a known host again changes nothing), so the hosts the user connects to are recorded. No question is
/// asked here: a new host is announced to the page with what the server knows about it (`registry.rs`), and the
/// naming dialog is a separate interface package; a changed key or machine name is only logged.
fn observe_connects(services: &Weak<Services>, host: &Host, ssh: &Arc<SshManager>, systems: &Arc<Registry>, core: partnerit_systems::CoreRef) -> tokio::task::JoinHandle<()> {
    let services = services.clone();
    let mut rx = host.subscribe();
    let ssh = Arc::downgrade(ssh);
    let systems = Arc::downgrade(systems);
    rt::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(HostEvent::ToolFinished { tool: Some(tool), ok: true, .. }) if tool == CONNECT_TOOL => {}
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return,
            }
            let (Some(ssh), Some(systems)) = (ssh.upgrade(), systems.upgrade()) else { return };
            for session in ssh.list() {
                let Some(evidence) = ssh.host_evidence(&session.name) else { continue };
                // The records of the session written from now on name the registry's host (`partnerit_audit::server`).
                if let (Some(id), Some(key)) = (observe_one(&services, &systems, &evidence, &core), ssh.session_key(&session.name)) {
                    partnerit_audit::server::bind_host_id(&key, &id);
                }
            }
        }
    })
}

/// The registry observes one session's host evidence: a new host is recorded with the core's reach and announced, a
/// known one gets the core's reach, a changed key or machine name is only logged. Also the hand-over of a person
/// session without the knowledge layer (`ssh_person.rs`).
pub(crate) fn observe_one(services: &Weak<Services>, systems: &Registry, evidence: &partnerit_systems::Evidence, core: &partnerit_systems::CoreRef) -> Option<String> {
    let observed = systems.observe(evidence);
    if let Some(host) = observed.as_ref().ok().and_then(|o| o.first_connection()) {
        announce_recorded(services, host.clone());
    }
    match observed {
        Ok(partnerit_systems::Observation::New { host }) => {
            record_reach(systems, &host, core);
            let id = host.id.clone();
            announce_recorded(services, host);
            Some(id)
        }
        Ok(partnerit_systems::Observation::KeyChanged { host }) => {
            eprintln!("[PartnerIT] the host key of {} changed (known host {}); nothing recorded", evidence.address, host.short_id());
            None
        }
        Ok(partnerit_systems::Observation::Known { name_changed: Some(_), host, .. }) => {
            eprintln!("[PartnerIT] host {} reports another machine name; nothing recorded", host.short_id());
            // Perhaps a clone of the known host: the session's records keep the address and name no host.
            None
        }
        Ok(partnerit_systems::Observation::Known { host, .. }) => {
            record_reach(systems, &host, core);
            Some(host.id)
        }
        Ok(_) => None,
        Err(e) => {
            eprintln!("[PartnerIT] the host of {} could not be recorded: {e}", evidence.address);
            None
        }
    }
}

#[cfg(unix)]
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// A visibly fake core for the tests.
#[cfg(test)]
pub(crate) fn test_core() -> CoreContext {
    CoreContext { instance: "core-fake-test".into(), host: "host-fake".into(), account: "account-fake".into() }
}

// ---- what the page sees

fn emit_prompts(ui: &dyn UiPort, view: PromptsView) {
    ui::questions(ui, QuestionQueue::Ssh, view);
}

/// Where a hold came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginView {
    /// An SSH session: its name and target (`user@host:port`), when it still exists.
    Ssh { session: String, target: Option<String> },
    /// An RDP session (`kind == "rdp"`): its name and target (`host:port`), when it still exists.
    Rdp { session: String, target: Option<String> },
    /// A VNC session (`kind == "vnc"`): its name and target (`host:port`), when it still exists.
    Vnc { session: String, target: Option<String> },
    /// A device's console (`kind == "console"`): its name and target (`host:port` or the serial port), when it still exists.
    Console { session: String, target: Option<String> },
    /// A web session (`kind == "web"`): its name and the origin of its current page, when it still exists. The hold's
    /// element has a picture: the command `approval_picture` (`web.rs`).
    Web { session: String, origin: Option<String> },
    /// The agent's own shell, in its working directory.
    Local { directory: Option<String> },
    Other { origin: String },
}

/// One section of the measured report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SectionView {
    pub title: String,
    pub server: Option<String>,
    /// The gate's typed outcome (`kind` plus its numbers), translated by the page.
    pub outcome: Value,
    /// The gate's English summary, shown when the page has no text for the outcome.
    pub summary: String,
    pub items: Vec<String>,
    pub more: u64,
    /// Each note's typed form plus `text`, its English text.
    pub notes: Vec<Value>,
}

/// One pending hold as the panel shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HoldView {
    pub id: String,
    /// The command, redacted.
    pub command: String,
    pub origin: OriginView,
    /// The asking conversation's full identifier; `None` when it is not known.
    pub conversation: Option<String>,
    /// Who the conversation is, as a session row names its holder; `None` when it is not known.
    pub asker: Option<crate::sessions::HolderView>,
    pub forced: bool,
    pub measuring: bool,
    pub summary: String,
    /// Time left before the hold is refused, when this was sent; the page counts down.
    pub remaining_ms: u64,
    /// The same as `remaining_ms`, under the name every timed question of the window carries (`answerWithinMs`).
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
    pub sections: Vec<SectionView>,
    /// The incident of the secret that `command` shows as a marker (`incident_evidence` shows the value).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incident: Option<String>,
    /// The entry of a menu that the input chooses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub menu: Option<HeldMenu>,
}

/// The hold without who asks, which [`HoldViews`] adds.
pub fn hold_view(
    s: &Status,
    origin: Option<partnerit_approvals::HoldOrigin>,
    sessions: &[partnerit_ssh::SessionInfo],
    rdp: &[partnerit_rdp_tools::SessionInfo],
    vnc: &[partnerit_vnc_tools::SessionInfo],
    web: &[partnerit_web_tools::SessionInfo],
    console: &[partnerit_console::SessionInfo],
) -> HoldView {
    let incident = origin.as_ref().and_then(|o| o.incident.clone());
    let menu = origin.as_ref().and_then(|o| o.menu.clone());
    let origin = match (&s.session, origin) {
        (Some(key), _) if key.starts_with("web-") => {
            match web.iter().find(|i| i.key == *key) {
                Some(i) => OriginView::Web { session: i.name.clone(), origin: Some(i.origin.clone()) },
                None => OriginView::Web { session: key.clone(), origin: None },
            }
        }
        (Some(key), _) if key.starts_with("vnc-") => {
            match vnc.iter().find(|i| i.key == *key) {
                Some(i) => OriginView::Vnc { session: i.name.clone(), target: Some(i.target.clone()) },
                None => OriginView::Vnc { session: key.clone(), target: None },
            }
        }
        (Some(key), _) if key.starts_with("console-") => {
            match console.iter().find(|i| i.key == *key) {
                Some(i) => OriginView::Console { session: i.name.clone(), target: Some(i.target.clone()) },
                None => OriginView::Console { session: key.clone(), target: None },
            }
        }
        (Some(key), _) if key.starts_with("rdp-") => {
            match rdp.iter().find(|i| i.key == *key) {
                Some(i) => OriginView::Rdp { session: i.name.clone(), target: Some(i.target.clone()) },
                None => OriginView::Rdp { session: key.clone(), target: None },
            }
        }
        (Some(key), _) if key.starts_with("ssh-") => {
            match sessions.iter().find(|i| i.key == *key) {
                Some(i) => OriginView::Ssh { session: i.name.clone(), target: Some(i.target.clone()) },
                None => OriginView::Ssh { session: key.clone(), target: None },
            }
        }
        // A hold of a `tmux_display_*` call: its report names the display session; the page has no kind of its own for it.
        (Some(key), _) if key.starts_with("display-") => OriginView::Other { origin: "display session".into() },
        (None, Some(o)) if o.origin == "local shell" => OriginView::Local { directory: o.cwd.map(|d| d.display().to_string()) },
        (None, None) => OriginView::Local { directory: None },
        (_, o) => OriginView::Other { origin: o.map(|o| o.origin).unwrap_or_default() },
    };
    HoldView {
        id: s.id.as_str().to_string(),
        command: s.command.clone(),
        origin,
        conversation: None,
        asker: None,
        forced: s.forced,
        measuring: s.measuring,
        summary: s.summary.clone(),
        incident,
        menu,
        remaining_ms: s.remaining.as_millis() as u64,
        answer_within_ms: Some(s.remaining.as_millis() as u64),
        sections: s
            .report
            .sections
            .iter()
            .map(|sec| SectionView {
                title: sec.title.clone(),
                server: sec.server.clone(),
                outcome: serde_json::to_value(&sec.outcome).unwrap_or(Value::Null),
                summary: sec.summary_en(),
                items: sec.items.clone(),
                more: sec.more,
                notes: sec
                    .notes
                    .iter()
                    .map(|n| {
                        let mut v = serde_json::to_value(n).unwrap_or_else(|_| json!({}));
                        if let Value::Object(m) = &mut v {
                            m.insert("text".into(), json!(n.en()));
                        }
                        v
                    })
                    .collect(),
            })
            .collect(),
    }
}

// ---- commands of the page

/// The open questions of `ssh` and `su` (the page reads them once, then follows `ssh-prompts`).
pub fn prompts_pending(services: &Arc<Services>) -> PromptsView {
    services.running().map(|r| r.prompts.view()).unwrap_or_default()
}

/// The answer to one question. `value` is the typed text, only with `choice: "text"`.
pub fn prompt_answer(services: &Arc<Services>, id: u64, choice: Choice, value: Option<Typed>) -> Result<(), ApiError> {
    let r = services.require()?;
    r.prompts.answer(id, choice, value).map_err(|e| ApiError::new(e.code()))
}

pub fn prompt_notice_dismiss(services: &Arc<Services>, id: u64) {
    if let Some(r) = services.running() {
        r.prompts.dismiss_notice(id);
    }
}

/// The pending holds (the page reads them once, then follows `approvals`).
pub fn approvals_pending(services: &Arc<Services>) -> Vec<HoldView> {
    services.running().map(|r| r.holds.pending()).unwrap_or_default()
}

/// The holds that no longer wait, the latest first (the page reads them once, then follows `approvals-ended`).
pub fn approvals_ended(services: &Arc<Services>) -> Vec<EndedHoldView> {
    services.running().map(|r| r.holds.ended()).unwrap_or_default()
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approve,
    Cancel,
}

/// The user's decision on one hold: the approval id and the choice, nothing else. A decision that comes too late says
/// how the hold ended (`approval_ended`, `holds.rs`); it changes nothing.
pub fn approval_decide(services: &Arc<Services>, id: String, decision: Decision) -> Result<(), ApiError> {
    let r = services.require()?;
    let d = match decision {
        Decision::Approve => PanelDecision::Approve,
        Decision::Cancel => PanelDecision::Cancel,
    };
    decide_hold(&r.panel, &ApprovalId::from(id.as_str()), d)
}

fn decide_hold(panel: &Panel, id: &ApprovalId, decision: PanelDecision) -> Result<(), ApiError> {
    panel.decide(id, decision).map(|_| ()).map_err(|_| match panel.ended_of(id) {
        Some(e) => ApiError::with("approval_ended", json!({ "state": e.status.state, "reason": e.reason, "ended_ms": e.ended_ms })),
        None => ApiError::new("approval_not_found"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_approvals::State as HoldState;
    use partnerit_gate::report::{Note, Outcome, Report, Section};

    #[test]
    fn the_login_record_names_how_the_login_came_about_and_a_later_start_is_stored() {
        let dir = std::env::temp_dir().join(format!("partnerit-login-method-test-{}", std::process::id()));
        let services = Services::new(ServicesConfig {
            ui: Arc::new(crate::ui::NoUi),
            gate: Gate::new(true),
            manager: Arc::new(Manager::new(Vec::new(), std::path::PathBuf::from("/"))),
            data_dir: dir.join("data"),
            runtime_dir: dir.join("run"),
            resource_dir: None,
            program: dir.join("bin/partnerit-core"),
            core: test_core(),
            standalone: true,
            hooks: Default::default(),
            kube: None,
        });
        assert_eq!(services.take_login_method(), "stored");
        services.note_interactive_login();
        assert_eq!(services.take_login_method(), "interactive");
        assert_eq!(services.take_login_method(), "stored");
        services.note_delegated_login();
        assert_eq!(services.take_login_method(), "delegated");
        assert_eq!(services.take_login_method(), "stored");
    }

    /// The services look for the Kubernetes contexts beside their start: a `kubectl` that answers late delays neither the start
    /// nor the stop (job-iwj4.4).
    #[cfg(unix)]
    #[test]
    fn the_contexts_are_found_beside_the_start_and_a_slow_kubectl_holds_nothing() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Instant;
        let dir = tempfile::tempdir().unwrap();
        let (kubectl, config) = (dir.path().join("kubectl"), dir.path().join("config"));
        std::fs::write(&config, "c\tdemo\tdemo\t\ns\tdemo\thttps://k8s.example.test:6443\n").unwrap();
        // Answers the first time and then not any more.
        std::fs::write(&kubectl, format!("#!/bin/sh\n[ -e {d}/ran ] && sleep 60\ntouch {d}/ran\ncat \"$4\"\n", d = dir.path().display())).unwrap();
        std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let program = partnerit_kb_tools::local::LocalProgram { program: kubectl.into(), env: Vec::new(), directory: None };
        let kube = partnerit_kb_tools::KubeSetup { program, files: vec![config.clone()], home: None, default_file: None };
        let manager = Arc::new(Manager::new(Vec::new(), std::path::PathBuf::from("/")));
        rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
        let services = Services::new(ServicesConfig {
            ui: Arc::new(crate::ui::NoUi),
            gate: Gate::new(true),
            manager,
            data_dir: dir.path().join("data"),
            runtime_dir: dir.path().join("run"),
            resource_dir: None,
            program: dir.path().join("bin/partnerit-core"),
            core: test_core(),
            standalone: true,
            hooks: Default::default(),
            kube: Some(kube),
        });
        services.want();
        rt::handle().block_on(services.start());
        let running = services.running().expect("the services run");
        let layer = running.knowledge.clone().expect("the knowledge layer");
        let until = Instant::now() + Duration::from_secs(10);
        while layer.contexts().contexts.is_empty() {
            assert!(Instant::now() < until, "the context was not found");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(layer.contexts().contexts[0].context, "demo");
        drop(layer);
        // The file changed; this reading hangs when the services stop.
        std::fs::write(&config, "c\tother\tdemo\t\n").unwrap();
        running.discover_contexts();
        drop(running);
        std::thread::sleep(Duration::from_millis(200));
        // A read-only launch directory, as Antigravity CLI gets one, goes with the stop, and the credentials beside it too (job-d4c0).
        let launches = dir.path().join("run/launches");
        let sealed = launches.join("launch-fake/agy");
        std::fs::create_dir_all(&sealed).unwrap();
        std::fs::write(launches.join("launch-fake/hook.key"), "FAKE").unwrap();
        std::fs::write(sealed.join("hooks.json"), "{}").unwrap();
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o500)).unwrap();
        let stopping = Instant::now();
        services.stop_blocking(crate::services::Ending::CoreStopped);
        assert!(stopping.elapsed() < Duration::from_secs(4), "{:?}", stopping.elapsed());
        assert!(!launches.exists(), "the launch directories are removed");
    }

    fn status(session: Option<&str>) -> Status {
        Status {
            id: ApprovalId::from("ap-1-fake"),
            state: HoldState::Pending,
            used: false,
            expired: false,
            command: "rm -rf /tmp/x".into(),
            conversation: "conv".into(),
            session: session.map(str::to_string),
            forced: false,
            report: Report {
                sections: vec![Section {
                    title: "ssh run · rm -rf".into(),
                    server: Some("host:/tmp".into()),
                    command: "rm -rf /tmp/x".into(),
                    outcome: Outcome::RemoveFiles { files: 12, bytes: 4096, capped_at: None },
                    items: vec!["/tmp/x".into()],
                    more: 0,
                    notes: vec![Note::TimedOut { seconds: 5 }],
                }],
            },
            summary: "delete 12 files (about 4.0 KB)".into(),
            remaining: Duration::from_secs(90),
            measuring: false,
            limit: Duration::from_secs(600),
        }
    }

    fn session(id: u64) -> partnerit_ssh::SessionInfo {
        partnerit_ssh::SessionInfo {
            name: "ai-127-0-0-1".into(),
            id,
            key: format!("ssh-{id}"),
            target: "tester@127.0.0.1:2222".into(),
            phase: partnerit_ssh::Phase::Ready,
            state: "READY",
            no_shell: false,
            no_shell_shows: None,
            holder: None,
            idle_secs: 0,
            identity: None,
            terminal: "t".into(),
            created_ms: 0,
            paused: None,
            last_command: None,
            person: None,
        }
    }

    #[test]
    fn a_hold_shows_its_origin_measurement_and_time_left() {
        let v = hold_view(&status(Some("ssh-3")), None, &[session(3)], &[], &[], &[], &[]);
        assert_eq!(v.origin, OriginView::Ssh { session: "ai-127-0-0-1".into(), target: Some("tester@127.0.0.1:2222".into()) });
        assert_eq!(v.remaining_ms, 90_000);
        let s = &v.sections[0];
        assert_eq!(s.outcome["kind"], "remove_files");
        assert_eq!(s.outcome["files"], 12);
        assert_eq!(s.notes[0]["kind"], "timed_out");
        assert!(s.notes[0]["text"].as_str().unwrap().contains("5 s"));

        let gone = hold_view(&status(Some("ssh-9")), None, &[session(3)], &[], &[], &[], &[]);
        assert_eq!(gone.origin, OriginView::Ssh { session: "ssh-9".into(), target: None });
        let local = hold_view(&status(None), Some(partnerit_approvals::HoldOrigin { origin: "local shell".into(), cwd: Some("/w".into()), incident: Some("inc-1".into()), menu: None }), &[], &[], &[], &[], &[]);
        assert_eq!(local.origin, OriginView::Local { directory: Some("/w".into()) });
        assert_eq!((local.incident.as_deref(), gone.incident), (Some("inc-1"), None));
    }

    #[tokio::test]
    async fn a_late_decision_says_how_the_hold_ended() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open_audit(dir.path(), "dev-1", &test_core()).unwrap();
        let mut cfg = ApprovalsConfig::new(Arc::new(partnerit_secrets::AuditRedactor), None);
        cfg.hold_limit = Duration::from_millis(200);
        let (svc, panel) = Approvals::new(Arc::new(audit), cfg);
        let spec = partnerit_approvals::HoldSpec {
            display: "rm -rf x".into(),
            exact: "rm -rf x".into(),
            conversation: "conv-fake-1".into(),
            session: Some("ssh-1".into()),
            origin: "ssh run".into(),
            forced: false,
            rule: None,
            risks: Vec::new(),
            incident: None,
            menu: None,
        };
        let expired = svc.hold(&spec, Report::default()).unwrap().id;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let e = decide_hold(&panel, &expired, PanelDecision::Approve).unwrap_err();
        assert_eq!((&*e.code, &e.data["state"], &e.data["reason"]), ("approval_ended", &json!("timed_out"), &json!("no_answer")));
        assert!(e.data["ended_ms"].is_u64());

        let elsewhere = svc.hold(&spec, Report::default()).unwrap().id;
        decide_hold(&panel, &elsewhere, PanelDecision::Cancel).unwrap();
        let e = decide_hold(&panel, &elsewhere, PanelDecision::Approve).unwrap_err();
        assert_eq!((&*e.code, &e.data["state"], &e.data["reason"]), ("approval_ended", &json!("cancelled"), &json!("panel")));
        assert_eq!(decide_hold(&panel, &ApprovalId::from("ap-9-none"), PanelDecision::Approve).unwrap_err().code, "approval_not_found");
    }

    #[test]
    fn a_vnc_hold_names_its_session() {
        let vnc = partnerit_vnc_tools::SessionInfo {
            name: "ai-127-0-0-1-vnc-5901".into(),
            id: 4,
            key: "vnc-4".into(),
            target: "127.0.0.1:5901".into(),
            route: "direct (loopback)".into(),
            state: "READY",
            holder: None,
            idle_secs: 0,
            server_name: String::new(),
            security: "VNC authentication",
            created_ms: 0,
            paused_by: None,
            paused_since_ms: None,
            desktop: (1024, 768),
            via: None,
            person: None,
        };
        let v = hold_view(&status(Some("vnc-4")), None, &[], &[], &[vnc], &[], &[]);
        assert_eq!(v.origin, OriginView::Vnc { session: "ai-127-0-0-1-vnc-5901".into(), target: Some("127.0.0.1:5901".into()) });
        let gone = hold_view(&status(Some("vnc-9")), None, &[], &[], &[], &[], &[]);
        assert_eq!(gone.origin, OriginView::Vnc { session: "vnc-9".into(), target: None });
    }

    #[test]
    fn a_web_hold_names_its_session_and_origin() {
        let web = partnerit_web_tools::SessionInfo {
            name: "ai-web-panel".into(),
            id: 2,
            key: "web-2".into(),
            purpose: "check the backups".into(),
            origin: "https://panel.example.test".into(),
            url: "https://panel.example.test/hosts".into(),
            title: "Hosts".into(),
            tabs: 1,
            state: "READY",
            holder: None,
            idle_secs: 0,
            created_ms: 0,
            paused_by: None,
            paused_since_ms: None,
            view: (1280, 800),
            placement: "core",
            person: None,
            tunnel: None,
        };
        let v = hold_view(&status(Some("web-2")), None, &[], &[], &[], &[web], &[]);
        assert_eq!(v.origin, OriginView::Web { session: "ai-web-panel".into(), origin: Some("https://panel.example.test".into()) });
        let json = serde_json::to_value(&v.origin).unwrap();
        assert_eq!(json, json!({"kind": "web", "session": "ai-web-panel", "origin": "https://panel.example.test"}));
        let gone = hold_view(&status(Some("web-9")), None, &[], &[], &[], &[], &[]);
        assert_eq!(gone.origin, OriginView::Web { session: "web-9".into(), origin: None });
    }

    #[test]
    fn an_audit_log_held_by_another_writer_fails_the_start_and_a_retry_after_the_release_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let holder = open_audit(dir.path(), "dev-1", &test_core()).expect("the first open succeeds");

        let failure = open_audit(dir.path(), "dev-1", &test_core()).err().expect("the second open is refused");
        assert_eq!(failure.code, tools_status::AUDIT_LOCKED);
        assert!(failure.detail.contains("dev-1.jsonl"), "{}", failure.detail);
        let status = tools_status::status_of(false, false, Some(&failure), true);
        assert_eq!(status.state, "failed");
        assert_eq!(status.reason.unwrap().code, "audit_locked");
        // While it is failed, a launch is refused with the reason instead of running without the tools.
        let refusal = tools_status::refusal(&failure);
        assert_eq!(refusal.code, "tools_failed");
        assert_eq!(refusal.data["code"], "audit_locked");

        drop(holder);
        let writer = open_audit(dir.path(), "dev-1", &test_core()).expect("the retry after the release succeeds");
        assert_eq!(tools_status::status_of(true, false, None, true).state, "ready");
        drop(writer);
    }

    #[test]
    fn an_audit_log_of_another_device_is_unwritable_not_locked() {
        let dir = tempfile::tempdir().unwrap();
        let first = open_audit(dir.path(), "dev-1", &test_core()).unwrap();
        first.append(&Context::default(), Event::Unknown { kind: "x".into(), data: json!({}) }).unwrap();
        drop(first);
        std::fs::rename(dir.path().join("audit/dev-1.jsonl"), dir.path().join("audit/dev-2.jsonl")).unwrap();
        let failure = open_audit(dir.path(), "dev-2", &test_core()).err().expect("the file belongs to dev-1");
        assert_eq!(failure.code, tools_status::AUDIT_UNWRITABLE);
    }

    #[test]
    fn device_ids_become_safe_file_names() {
        assert_eq!(file_name_of("dev-1_a"), "dev-1_a");
        assert_eq!(file_name_of("../x/y"), "___x_y");
        assert_eq!(file_name_of(""), "device");
    }

    #[test]
    fn the_password_socket_stays_in_private_or_runtime_directories() {
        let p = runtime_dir(Isolation::Private { selftest: true }, "alice");
        assert!(p.ends_with("partnerit-test-alice"));
    }
}
