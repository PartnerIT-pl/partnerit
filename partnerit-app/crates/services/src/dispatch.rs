//! The commands of the services by name: `ui.call {command, args}` of the link (`partnerit-app/crates/link/PROTOCOL.md`,
//! section 5.1) reaches each of them here.
//!
//! `args` is the JSON object the page passes to the command: the argument names of the command functions, multi-word
//! names in camelCase (`hostId`, `systemId`, `collectionDisabled`), as the page has always written them. The result is
//! the command's result as JSON, or its [`ApiError`]. Arguments of a wrong shape are `invalid_arguments`, an unknown
//! command is `unknown_command`.
//!
//! What travels on the link's other classes instead:
//! - `terminal_subscribe` and `terminal_ack`: a terminal is a byte stream (`terminal.attach`), metered by the link's
//!   CREDIT;
//! - `rdp_view_open`, `vnc_view_open`, `web_view_open`, `display_view_open` and their `*_view_ack`: a desktop view is
//!   a frame stream (`view.open`), acknowledged by the link's ACK.
//!
//! Those answer `stream_command` with the method to use. Every other command, `*_view_close` and `*_view_input`
//! included, is reached here. `approval_picture` answers `{"png": "<base64>"}`: a command result is JSON.

use crate::agents::StartRequest;
use crate::audit_view::{AuditFilter, FacetCache};
use crate::error::ApiError;
use crate::gate::Gate;
use crate::pty_host::Manager;
use crate::services::{Decision, Services};
use crate::terminals::OpenRequest;
use crate::{access, access_probe, agents, audit_view, console, display, handover, host_addresses, host_merge, host_move, host_questions, inbox, issues, kb_view, notes, rdp, rdp_powershell, rdp_view, registry, registry_person, registry_targets, services, sessions, ssh_person, sync, terminals, tools_status, vnc, vnc_view, web, web_view, workspaces};
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;
use std::sync::Arc;

/// Every command reachable by `ui.call`, in the order of the window's command list.
pub const COMMANDS: &[&str] = &[
    "core_ready",
    "terminal_open",
    "terminal_subscribe",
    "terminal_ack",
    "terminal_input",
    "terminal_resize",
    "terminal_close",
    "terminal_list",
    "prompts_pending",
    "prompt_answer",
    "prompt_notice_dismiss",
    "approvals_pending",
    "approvals_ended",
    "approval_decide",
    "tools_status",
    "tools_retry",
    "agent_start",
    "agents_list",
    "agents_ended",
    "agent_clis",
    "agent_default_directory",
    "agent_directory_check",
    "sessions_list",
    "session_pause",
    "session_takeover",
    "session_resume",
    "session_disconnect",
    "session_view",
    "session_take_back",
    "user_ssh_open",
    "user_rdp_open",
    "user_vnc_open",
    "user_console_open",
    "user_web_open",
    "user_open_cancel",
    "web_open_external",
    "sessions_prompts_pending",
    "sessions_prompt_answer",
    "rdp_prompts_pending",
    "rdp_prompt_answer",
    "rdp_session_pause",
    "rdp_session_resume",
    "rdp_session_takeover",
    "rdp_session_disconnect",
    "rdp_powershell_view",
    "rdp_powershell_start",
    "rdp_powershell_run",
    "rdp_powershell_password",
    "rdp_view_open",
    "rdp_view_ack",
    "rdp_view_close",
    "rdp_view_input",
    "console_prompts_pending",
    "console_prompt_answer",
    "secret_prompts_pending",
    "secret_prompt_answer",
    "console_session_view",
    "console_session_pause",
    "console_session_resume",
    "console_session_takeover",
    "console_session_disconnect",
    "console_session_break",
    "serial_ports",
    "vnc_prompts_pending",
    "vnc_prompt_answer",
    "vnc_session_pause",
    "vnc_session_resume",
    "vnc_session_takeover",
    "vnc_session_disconnect",
    "vnc_view_open",
    "vnc_view_ack",
    "vnc_view_close",
    "vnc_view_input",
    "display_sessions",
    "agent_programs",
    "display_programs_decide",
    "display_view_open",
    "display_view_ack",
    "display_view_close",
    "display_view_input",
    "display_resize",
    "web_prompts_pending",
    "web_prompt_answer",
    "web_session_pause",
    "web_session_resume",
    "web_session_takeover",
    "web_session_disconnect",
    "web_tabs",
    "web_user_navigate",
    "web_user_back",
    "web_user_tab_select",
    "web_user_tab_close",
    "web_user_tab_new",
    "web_status",
    "web_files_answer",
    "web_download_answer",
    "web_downloads",
    "rdp_clipboard_set",
    "rdp_clipboard_get",
    "vnc_clipboard_set",
    "vnc_clipboard_get",
    "display_clipboard_set",
    "display_clipboard_get",
    "web_clipboard_get",
    "approval_picture",
    "web_view_open",
    "web_view_ack",
    "web_view_close",
    "web_view_input",
    "web_view_resize",
    "web_select_options",
    "web_select_choose",
    "web_dialog_answer",
    "audit_page",
    "audit_facets",
    "audit_verify",
    "sync_status",
    "sync_send_now",
    "registry_lookup_host",
    "registry_attach_host",
    "registry_systems_list",
    "registry_hosts_observed",
    "registry_systems_observed",
    "registry_hosts_merged",
    "registry_hosts_unassigned",
    "registry_system_create",
    "registry_host_assign",
    "registry_host_unassign",
    "registry_system_rename",
    "workspaces_list",
    "workspace_create",
    "workspace_rename",
    "workspace_move",
    "workspace_delete_info",
    "workspace_delete",
    "registry_system_workspace_set",
    "registry_host_workspace_set",
    "registry_system_delete",
    "registry_system_keep_local",
    "registry_system_add",
    "registry_system_edit_info",
    "registry_system_update",
    "registry_host_add",
    "registry_host_update",
    "registry_host_delete_info",
    "registry_host_delete",
    "host_questions",
    "host_question_answer",
    "host_address_split",
    "host_address_accept",
    "host_address_remove",
    "host_move_preview",
    "host_move",
    "host_merge_info",
    "host_merge",
    "registry_targets_list",
    "registry_context_link",
    "registry_profile_link",
    "registry_target_place",
    "registry_target_scope_set",
    "registry_target_unplace",
    "registry_target_production_set",
    "registry_target_check",
    "registry_target_collect",
    "registry_target_delete_info",
    "registry_target_delete",
    "kb_overview",
    "kb_document",
    "kb_notes",
    "kb_note_add",
    "kb_note_edit",
    "kb_note_delete",
    "kb_facts",
    "kb_settings_get",
    "kb_settings_set",
    "host_access",
    "kb_access_set",
    "kb_access_confirm",
    "kb_access_retire",
    "kb_access_delete",
    "access_check",
    "access_probe_defaults",
    "access_check_target",
    "access_probe_target",
    "access_probe_suggest",
    "incidents_list",
    "incidents_counts",
    "incident_evidence",
    "incident_confirm",
    "incident_dismiss",
    "incident_reopen",
    "issues_list",
    "issues_counts",
    "issues_revision",
    "issue_show",
    "issue_create",
    "issue_update",
    "issue_comment",
    "issue_close",
    "issue_reopen",
    "issue_dep_add",
    "issue_dep_remove",
];

/// What the commands act on.
#[derive(Clone)]
pub struct Commands {
    pub services: Arc<Services>,
    pub manager: Arc<Manager>,
    pub gate: Arc<Gate>,
    pub facets: Arc<FacetCache>,
}

type Answer = Result<Box<RawValue>, ApiError>;

fn yes() -> bool {
    true
}

fn args<T: DeserializeOwned>(raw: &RawValue) -> Result<T, ApiError> {
    // `null` (no arguments) reads as an empty object, so a command whose arguments are all optional takes it.
    let text = if raw.get().trim() == "null" { "{}" } else { raw.get() };
    serde_json::from_str(text).map_err(|e| ApiError::with("invalid_arguments", json!({ "detail": e.to_string() })))
}

fn ok<T: Serialize>(v: T) -> Answer {
    serde_json::value::to_raw_value(&v).map_err(|e| ApiError::with("core_error", json!({ "detail": e.to_string() })))
}

fn done<T: Serialize>(r: Result<T, ApiError>) -> Answer {
    r.and_then(ok)
}

fn stream(method: &str) -> Answer {
    Err(ApiError::with("stream_command", json!({ "method": method })))
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
struct NumId {
    id: u64,
}

#[derive(Deserialize)]
struct Name {
    name: String,
}

#[derive(Deserialize)]
struct IdName {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct View {
    view: u64,
}

#[derive(Deserialize)]
struct SessionName {
    session: String,
}

/// The text of a `*_clipboard_set`.
#[derive(Deserialize)]
struct Text {
    name: String,
    text: String,
}

#[derive(Deserialize)]
struct Takeover {
    name: String,
    conversation: String,
}

#[derive(Deserialize)]
struct Events<T> {
    name: String,
    events: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostSystem {
    host_id: String,
    system_id: String,
}

#[derive(Deserialize)]
struct Target {
    kind: String,
    id: String,
}

impl Commands {
    /// Runs `command` with `args` (see the module documentation).
    pub async fn call(&self, command: &str, raw: &RawValue) -> Answer {
        self.call_from(None, command, raw).await
    }

    /// Runs `command` for the window's link of generation `link` (`None`: not a link's call, as an agent's tool call
    /// is). `incident_evidence`, `incident_dismiss`, the answers to blocked prompts (`secret_prompts.rs`), `display_programs_decide` and a decision in `terminal_close` are refused without one. `terminal_open` looks at it too: the person's terminal gets the display its own link forwards from the
    /// person's X server only when `link` is the current link ([`crate::display::CurrentLink::place_for`]).
    pub async fn call_from(&self, link: Option<u64>, command: &str, raw: &RawValue) -> Answer {
        let s = &self.services;
        let m = &self.manager;
        match command {
            // ---- terminals
            "core_ready" => done(terminals::core_ready(m).await),
            "terminal_open" => {
                #[derive(Deserialize)]
                struct A {
                    request: OpenRequest,
                }
                let a: A = args(raw)?;
                let displays = s.running().map(|r| r.display.clone());
                done(terminals::open_for_person(m, &self.gate, a.request, displays.as_deref(), link).await)
            }
            "terminal_subscribe" | "terminal_ack" => stream("terminal.attach"),
            "terminal_input" => {
                #[derive(Deserialize)]
                struct A {
                    id: String,
                    data: String,
                }
                let a: A = args(raw)?;
                done(terminals::terminal_input(m, s, a.id, a.data).await)
            }
            "terminal_resize" => {
                #[derive(Deserialize)]
                struct A {
                    id: String,
                    cols: u16,
                    rows: u16,
                }
                let a: A = args(raw)?;
                done(terminals::terminal_resize(m, a.id, a.cols, a.rows).await)
            }
            "terminal_close" => {
                #[derive(Deserialize)]
                struct A {
                    id: String,
                    /// The person's decision about the programs on the display session of an agent's terminal.
                    #[serde(default)]
                    programs: Option<display::programs::Decision>,
                    /// False: the person ends an agent whose terminal has no tab (the Sessions panel's End, job-48yx).
                    #[serde(default = "yes")]
                    tab: bool,
                }
                fn yes() -> bool {
                    true
                }
                let a: A = args(raw)?;
                // Both are the person's own acts in the window.
                if (a.programs.is_some() || !a.tab) && link.is_none() {
                    return Err(ApiError::new("window_only"));
                }
                done(terminals::terminal_close(m, s, a.id, a.programs, a.tab).await)
            }
            "terminal_list" => done(terminals::terminal_list(m).await),

            // ---- the password questions and the approval gate
            "prompts_pending" => ok(services::prompts_pending(s)),
            "prompt_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    choice: crate::prompts::Choice,
                    #[serde(default)]
                    value: Option<crate::prompts::Typed>,
                }
                let a: A = args(raw)?;
                done(services::prompt_answer(s, a.id, a.choice, a.value))
            }
            "prompt_notice_dismiss" => {
                let a: NumId = args(raw)?;
                ok(services::prompt_notice_dismiss(s, a.id))
            }
            "approvals_pending" => ok(services::approvals_pending(s)),
            "approvals_ended" => ok(services::approvals_ended(s)),
            "approval_decide" => {
                #[derive(Deserialize)]
                struct A {
                    id: String,
                    decision: Decision,
                }
                let a: A = args(raw)?;
                done(services::approval_decide(s, a.id, a.decision))
            }
            "tools_status" => ok(tools_status::tools_status(s)),
            "tools_retry" => done(tools_status::tools_retry(s).await),

            // ---- agents and sessions
            "agent_start" => {
                #[derive(Deserialize)]
                struct A {
                    request: StartRequest,
                }
                let a: A = args(raw)?;
                done(agents::agent_start(s, m, &self.gate, a.request).await)
            }
            "agents_list" => ok(agents::agents_list(s)),
            "agents_ended" => ok(agents::agents_ended(s)),
            "agent_clis" => ok(agents::agent_clis().await),
            "agent_default_directory" => {
                #[derive(Deserialize)]
                struct A {
                    #[serde(default)]
                    workspace: Option<String>,
                }
                done(agents::agent_default_directory(args::<A>(raw)?.workspace.as_deref()))
            }
            "agent_directory_check" => {
                #[derive(Deserialize)]
                struct A {
                    directory: String,
                    #[serde(default)]
                    workspace: Option<String>,
                }
                let a: A = args(raw)?;
                ok(agents::agent_directory_check(&a.directory, a.workspace.as_deref()))
            }
            "sessions_list" => ok(sessions::sessions_list(s)),
            "session_pause" => done(sessions::session_pause(s, args::<Name>(raw)?.name)),
            "session_resume" => done(sessions::session_resume(s, args::<Name>(raw)?.name)),
            "session_takeover" => {
                let a: Takeover = args(raw)?;
                done(sessions::session_takeover(s, a.name, a.conversation))
            }
            "session_disconnect" => done(sessions::session_disconnect(s, m, args::<Name>(raw)?.name).await),
            "session_view" => done(sessions::session_view(s, m, args::<Name>(raw)?.name)),
            "session_take_back" => {
                #[derive(Deserialize)]
                struct A {
                    kind: String,
                    name: String,
                }
                let a: A = args(raw)?;
                done(sessions::session_take_back(s, a.kind, a.name))
            }
            "user_ssh_open" => done(ssh_person::user_ssh_open(s, m, args::<ssh_person::UserSshOpen>(raw)?).await),
            "user_rdp_open" => done(crate::desktop_person::user_rdp_open(s, args::<crate::desktop_person::UserRdpOpen>(raw)?).await),
            "user_console_open" => done(console::user_console_open(s, m, args::<console::UserConsoleOpen>(raw)?).await),
            "user_vnc_open" => done(crate::desktop_person::user_vnc_open(s, args::<crate::desktop_person::UserVncOpen>(raw)?).await),
            "user_web_open" => done(crate::web_person::user_web_open(s, link, args::<crate::web_person::UserWebOpen>(raw)?).await),
            "user_open_cancel" => done(crate::attempts::user_open_cancel(s, m, args::<crate::attempts::UserOpenCancel>(raw)?).await),
            "web_open_external" => done(crate::web_person::web_open_external(s, link, args::<crate::web_person::WebOpenExternal>(raw)?)),
            // The agents' requests for the person's sessions (`handover.rs`).
            "sessions_prompts_pending" => ok(handover::sessions_prompts_pending(s)),
            "sessions_prompt_answer" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase", deny_unknown_fields)]
                struct A {
                    id: u64,
                    choice: handover::HandoverChoice,
                    #[serde(default)]
                    share_lines: Option<u32>,
                }
                let a: A = args(raw)?;
                done(handover::sessions_prompt_answer(s, a.id, a.choice, a.share_lines))
            }

            // ---- RDP
            "rdp_prompts_pending" => ok(rdp::rdp_prompts_pending(s)),
            "rdp_prompt_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    choice: crate::rdp_prompts::RdpChoice,
                    #[serde(default)]
                    value: Option<crate::rdp_prompts::Password>,
                }
                let a: A = args(raw)?;
                done(rdp::rdp_prompt_answer(s, a.id, a.choice, a.value))
            }
            "rdp_session_pause" => done(rdp::rdp_session_pause(s, args::<Name>(raw)?.name).await),
            "rdp_session_resume" => done(rdp::rdp_session_resume(s, args::<Name>(raw)?.name).await),
            "rdp_session_takeover" => {
                let a: Takeover = args(raw)?;
                done(rdp::rdp_session_takeover(s, a.name, a.conversation).await)
            }
            "rdp_session_disconnect" => done(rdp::rdp_session_disconnect(s, args::<Name>(raw)?.name).await),
            // The person's PowerShell: an agent uses its own tools, which pass the lease and the approval gate.
            "rdp_powershell_view" | "rdp_powershell_start" | "rdp_powershell_run" | "rdp_powershell_password" if link.is_none() => Err(ApiError::new("window_only")),
            "rdp_powershell_view" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    after: Option<u64>,
                    limit: Option<usize>,
                }
                let a: A = args(raw)?;
                done(rdp_powershell::rdp_powershell_view(s, a.name, a.after, a.limit))
            }
            "rdp_powershell_start" => done(rdp_powershell::rdp_powershell_start(s, args::<Name>(raw)?.name).await),
            "rdp_powershell_run" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    command: String,
                }
                let a: A = args(raw)?;
                done(rdp_powershell::rdp_powershell_run(s, a.name, a.command).await)
            }
            "rdp_powershell_password" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    variable: String,
                    account: Option<String>,
                    value: crate::rdp_prompts::Password,
                }
                let a: A = args(raw)?;
                done(rdp_powershell::rdp_powershell_password(s, a.name, a.variable, a.account, a.value).await)
            }
            "rdp_view_open" | "rdp_view_ack" => stream("view.open"),
            "rdp_view_close" => done(rdp_view::rdp_view_close(s, args::<View>(raw)?.view).await),
            "rdp_view_input" => {
                let a: Events<rdp_view::UserInput> = args(raw)?;
                done(rdp_view::rdp_view_input(s, a.name, a.events).await)
            }

            // ---- consoles of devices
            "console_prompts_pending" => ok(console::console_prompts_pending(s)),
            // An agent must neither see nor answer them: it would allow its own person's prompt.
            "secret_prompts_pending" | "secret_prompt_answer" if link.is_none() => Err(ApiError::new("window_only")),
            "secret_prompts_pending" => ok(s.running().map(|r| r.secret_prompts.view()).unwrap_or_default()),
            "secret_prompt_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    choice: crate::secret_prompts::SecretChoice,
                }
                let a: A = args(raw)?;
                done(s.require()?.secret_prompts.answer(a.id, a.choice, &s.user_label()))
            }
            "console_prompt_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    choice: crate::console_prompts::ConsoleChoice,
                    #[serde(default)]
                    value: Option<crate::console_prompts::Password>,
                }
                let a: A = args(raw)?;
                done(console::console_prompt_answer(s, a.id, a.choice, a.value))
            }
            "console_session_view" => done(console::console_session_view(s, m, args::<Name>(raw)?.name)),
            "console_session_pause" => done(console::console_session_pause(s, args::<Name>(raw)?.name)),
            "console_session_resume" => done(console::console_session_resume(s, args::<Name>(raw)?.name)),
            "console_session_takeover" => {
                let a: Takeover = args(raw)?;
                done(console::console_session_takeover(s, a.name, a.conversation))
            }
            "console_session_disconnect" => done(console::console_session_disconnect(s, m, args::<Name>(raw)?.name).await),
            "console_session_break" => done(console::console_session_break(s, args::<Name>(raw)?.name).await),
            "serial_ports" => done(console::serial_ports(s).await),

            // ---- VNC
            "vnc_prompts_pending" => ok(vnc::vnc_prompts_pending(s)),
            "vnc_prompt_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    choice: crate::vnc_prompts::VncChoice,
                    #[serde(default)]
                    value: Option<crate::vnc_prompts::Password>,
                }
                let a: A = args(raw)?;
                done(vnc::vnc_prompt_answer(s, a.id, a.choice, a.value))
            }
            "vnc_session_pause" => done(vnc::vnc_session_pause(s, args::<Name>(raw)?.name).await),
            "vnc_session_resume" => done(vnc::vnc_session_resume(s, args::<Name>(raw)?.name).await),
            "vnc_session_takeover" => {
                let a: Takeover = args(raw)?;
                done(vnc::vnc_session_takeover(s, a.name, a.conversation).await)
            }
            "vnc_session_disconnect" => done(vnc::vnc_session_disconnect(s, args::<Name>(raw)?.name).await),
            "vnc_view_open" | "vnc_view_ack" => stream("view.open"),
            "vnc_view_close" => done(vnc_view::vnc_view_close(s, args::<View>(raw)?.view).await),
            "vnc_view_input" => {
                let a: Events<vnc_view::VncInput> = args(raw)?;
                done(vnc_view::vnc_view_input(s, a.name, a.events).await)
            }

            // ---- display sessions
            "display_sessions" => ok(display::display_sessions(s)),
            "agent_programs" => {
                #[derive(Deserialize)]
                struct A {
                    terminal: String,
                }
                done(display::programs::agent_programs(s, &args::<A>(raw)?.terminal).await)
            }
            // The person's answer about an agent's programs: an agent has no link and cannot give it.
            "display_programs_decide" if link.is_none() => Err(ApiError::new("window_only")),
            "display_programs_decide" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    decision: display::programs::Decision,
                }
                let a: A = args(raw)?;
                let programs = display::programs::display_programs_decide(s, &a.name, a.decision).await;
                done(programs.map(|n| json!({ "decision": a.decision, "programs": n })))
            }
            "display_view_open" | "display_view_ack" => stream("view.open"),
            "display_view_close" => done(display::display_view_close(s, args::<View>(raw)?.view).await),
            "display_view_input" => {
                let a: Events<vnc_view::VncInput> = args(raw)?;
                done(display::display_view_input(s, a.name, a.events).await)
            }

            "display_resize" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    width: u16,
                    height: u16,
                }
                let a: A = args(raw)?;
                done(display::display_resize(s, a.name, a.width, a.height).await.map(|(width, height)| json!({ "width": width, "height": height })))
            }

            // ---- web
            "web_prompts_pending" => ok(web::web_prompts_pending(s)),
            "web_prompt_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    choice: crate::web_prompts::WebChoice,
                    #[serde(default)]
                    value: Option<crate::web_prompts::Password>,
                    #[serde(default)]
                    account: Option<String>,
                }
                let a: A = args(raw)?;
                done(web::web_prompt_answer(s, a.id, a.choice, a.value, a.account))
            }
            "web_session_pause" => done(web::web_session_pause(s, args::<Name>(raw)?.name).await),
            "web_session_resume" => done(web::web_session_resume(s, args::<Name>(raw)?.name).await),
            "web_session_takeover" => {
                let a: Takeover = args(raw)?;
                done(web::web_session_takeover(s, a.name, a.conversation).await)
            }
            "web_session_disconnect" => done(web::web_session_disconnect(s, args::<Name>(raw)?.name).await),
            "web_tabs" => done(web::web_tabs(s, args::<Name>(raw)?.name)),
            "web_user_navigate" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    url: String,
                }
                let a: A = args(raw)?;
                done(web::web_user_navigate(s, a.name, a.url).await)
            }
            "web_user_back" => done(web::web_user_back(s, args::<Name>(raw)?.name).await),
            "web_user_tab_select" | "web_user_tab_close" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    tab: String,
                }
                let a: A = args(raw)?;
                if command == "web_user_tab_select" {
                    done(web::web_user_tab_select(s, a.name, a.tab).await)
                } else {
                    done(web::web_user_tab_close(s, a.name, a.tab).await)
                }
            }
            "web_user_tab_new" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    #[serde(default)]
                    url: Option<String>,
                }
                let a: A = args(raw)?;
                done(web::web_user_tab_new(s, a.name, a.url).await)
            }
            "web_status" => ok(web::web_status(s)),
            "web_files_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    uploads: Vec<String>,
                }
                let a: A = args(raw)?;
                done(crate::files::web_files_answer(s, a.id, a.uploads))
            }
            "web_download_answer" => {
                #[derive(Deserialize)]
                struct A {
                    id: u64,
                    keep: bool,
                }
                let a: A = args(raw)?;
                done(crate::files::web_download_answer(s, a.id, a.keep))
            }
            "web_downloads" => done(crate::files::web_downloads(s, args::<SessionName>(raw)?.session)),
            "rdp_clipboard_set" => {
                let a: Text = args(raw)?;
                done(crate::clipboard::rdp_clipboard_set(s, a.name, a.text).await)
            }
            "rdp_clipboard_get" => done(crate::clipboard::rdp_clipboard_get(s, args::<Name>(raw)?.name).await),
            "vnc_clipboard_set" => {
                let a: Text = args(raw)?;
                done(crate::clipboard::vnc_clipboard_set(s, a.name, a.text).await)
            }
            "vnc_clipboard_get" => done(crate::clipboard::vnc_clipboard_get(s, args::<Name>(raw)?.name).await),
            "display_clipboard_set" => {
                let a: Text = args(raw)?;
                done(display::display_clipboard_set(s, a.name, a.text).await)
            }
            "display_clipboard_get" => done(display::display_clipboard_get(s, args::<Name>(raw)?.name).await),
            "web_clipboard_get" => done(crate::clipboard::web_clipboard_get(s, args::<Name>(raw)?.name).await),
            "approval_picture" => {
                let png = web::approval_picture(s, args::<Id>(raw)?.id)?;
                ok(json!({ "png": base64::engine::general_purpose::STANDARD.encode(png) }))
            }
            "web_view_open" | "web_view_ack" => stream("view.open"),
            "web_view_close" => done(web_view::web_view_close(s, args::<View>(raw)?.view).await),
            "web_view_input" => {
                let a: Events<partnerit_web::UserInput> = args(raw)?;
                done(web_view::web_view_input(s, a.name, a.events).await)
            }
            "web_view_resize" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    width: u32,
                    height: u32,
                }
                let a: A = args(raw)?;
                done(web_view::web_view_resize(s, a.name, a.width, a.height).await)
            }
            "web_select_options" => done(web_view::web_select_options(s, args::<Name>(raw)?.name).await),
            "web_select_choose" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    reference: String,
                    index: usize,
                }
                let a: A = args(raw)?;
                done(web_view::web_select_choose(s, a.name, a.reference, a.index).await)
            }
            "web_dialog_answer" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    #[serde(default)]
                    number: Option<u64>,
                    accept: bool,
                    #[serde(default)]
                    text: Option<String>,
                }
                let a: A = args(raw)?;
                done(web_view::web_dialog_answer(s, a.name, a.number, a.accept, a.text).await)
            }

            // ---- audit, synchronisation, registry, knowledge base, incidents
            "audit_page" => {
                #[derive(Deserialize)]
                struct A {
                    #[serde(default)]
                    filter: Option<AuditFilter>,
                    #[serde(default)]
                    before: Option<u64>,
                    #[serde(default)]
                    limit: Option<usize>,
                    #[serde(default)]
                    after: Option<u64>,
                }
                let a: A = args(raw)?;
                done(audit_view::audit_page(s, &self.facets, a.filter, a.before, a.limit, a.after).await)
            }
            "audit_facets" => {
                #[derive(Deserialize)]
                struct A {
                    #[serde(default)]
                    workspace: Option<String>,
                }
                done(audit_view::audit_facets(s, &self.facets, args::<A>(raw)?.workspace).await)
            }
            "audit_verify" => done(audit_view::audit_verify(s).await),
            "sync_status" => done(sync::sync_status(s)),
            "sync_send_now" => done(sync::sync_send_now(s).await),
            "registry_lookup_host" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                }
                done(registry::registry_lookup_host(s, args::<A>(raw)?.host_id).await)
            }
            "registry_attach_host" => {
                let a: HostSystem = args(raw)?;
                done(registry::registry_attach_host(s, a.host_id, a.system_id).await)
            }
            "registry_systems_list" => done(registry::registry_systems_list(s)),
            "registry_hosts_observed" => done(registry::registry_hosts_observed(s)),
            "registry_systems_observed" => done(registry::registry_systems_observed(s)),
            "registry_hosts_merged" => done(host_merge::registry_hosts_merged(s)),
            "registry_hosts_unassigned" => done(registry::registry_hosts_unassigned(s)),
            "registry_system_create" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    name: String,
                    prefix: String,
                    #[serde(default)]
                    areas: Vec<String>,
                }
                let a: A = args(raw)?;
                done(registry::registry_system_create(s, a.host_id, a.name, a.prefix, a.areas).await)
            }
            "registry_host_assign" => {
                let a: HostSystem = args(raw)?;
                done(registry::registry_host_assign(s, a.host_id, a.system_id).await)
            }
            "registry_host_unassign" => {
                let a: HostSystem = args(raw)?;
                done(registry::registry_host_unassign(s, a.host_id, a.system_id).await)
            }
            "workspaces_list" => done(workspaces::workspaces_list(s).await),
            "workspace_create" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    #[serde(default)]
                    parent: Option<String>,
                }
                let a: A = args(raw)?;
                done(workspaces::workspace_create(s, a.name, a.parent).await)
            }
            "workspace_rename" => {
                let a: IdName = args(raw)?;
                done(workspaces::workspace_rename(s, a.id, a.name).await)
            }
            "workspace_move" => {
                #[derive(Deserialize)]
                struct A {
                    id: String,
                    #[serde(default)]
                    parent: Option<String>,
                }
                let a: A = args(raw)?;
                done(workspaces::workspace_move(s, a.id, a.parent).await)
            }
            "workspace_delete_info" => done(workspaces::workspace_delete_info(s, args::<Id>(raw)?.id).await),
            "workspace_delete" => {
                #[derive(Deserialize)]
                struct A {
                    id: String,
                    expected: workspaces::Expected,
                }
                let a: A = args(raw)?;
                done(workspaces::workspace_delete(s, a.id, a.expected).await)
            }
            "registry_system_workspace_set" => {
                #[derive(Deserialize)]
                struct A {
                    system: String,
                    #[serde(default)]
                    workspace: Option<String>,
                }
                let a: A = args(raw)?;
                done(workspaces::registry_system_workspace_set(s, a.system, a.workspace).await)
            }
            "registry_host_workspace_set" => {
                #[derive(Deserialize)]
                struct A {
                    host: String,
                    #[serde(default)]
                    workspace: Option<String>,
                }
                let a: A = args(raw)?;
                done(workspaces::registry_host_workspace_set(s, a.host, a.workspace).await)
            }
            "registry_system_rename" => {
                #[derive(Deserialize)]
                struct A {
                    system: String,
                    name: String,
                }
                let a: A = args(raw)?;
                done(registry::registry_system_rename(s, a.system, a.name).await)
            }
            "registry_system_delete" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    system: String,
                    confirm_name: String,
                }
                let a: A = args(raw)?;
                done(registry::registry_system_delete(s, a.system, a.confirm_name).await)
            }
            "registry_system_keep_local" => {
                #[derive(Deserialize)]
                struct A {
                    system: String,
                }
                let a: A = args(raw)?;
                done(registry::registry_system_keep_local(s, a.system).await)
            }
            "registry_system_add" => {
                #[derive(Deserialize)]
                struct A {
                    name: String,
                    prefix: String,
                    #[serde(default)]
                    areas: Vec<String>,
                    #[serde(default)]
                    another: bool,
                }
                let a: A = args(raw)?;
                done(registry_person::registry_system_add(s, a.name, a.prefix, a.areas, a.another).await)
            }
            "registry_system_edit_info" => {
                #[derive(Deserialize)]
                struct A {
                    system: String,
                }
                done(registry_person::registry_system_edit_info(s, args::<A>(raw)?.system).await)
            }
            "registry_system_update" => {
                #[derive(Deserialize)]
                struct A {
                    system: String,
                    #[serde(default)]
                    name: Option<String>,
                    #[serde(default)]
                    prefix: Option<String>,
                    /// The whole list; absent or `null`: unchanged; `[]`: in no group.
                    #[serde(default)]
                    areas: Option<Vec<String>>,
                }
                let a: A = args(raw)?;
                done(registry_person::registry_system_update(s, a.system, a.name, a.prefix, a.areas).await)
            }
            "registry_host_add" => done(registry_person::registry_host_add(s, args(raw)?).await),
            "host_questions" | "host_question_answer" | "host_address_split" if link.is_none() => Err(ApiError::new("window_only")),
            "host_questions" => done(host_questions::host_questions(s).await),
            "host_question_answer" => done(host_questions::host_question_answer(s, args(raw)?).await),
            "host_address_split" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    address: String,
                }
                let a: A = args(raw)?;
                done(host_questions::host_address_split(s, a.host_id, a.address).await)
            }
            "host_address_accept" | "host_address_remove" if link.is_none() => Err(ApiError::new("window_only")),
            "host_address_accept" => done(host_addresses::host_address_accept(s, args(raw)?).await),
            "host_address_remove" => done(host_addresses::host_address_remove(s, args(raw)?).await),
            "host_move_preview" | "host_move" if link.is_none() => Err(ApiError::new("window_only")),
            "host_move_preview" => done(host_move::host_move_preview(s, args(raw)?).await),
            "host_move" => done(host_move::host_move(s, args(raw)?).await),
            "host_merge_info" | "host_merge" if link.is_none() => Err(ApiError::new("window_only")),
            "host_merge_info" => done(host_merge::host_merge_info(s, args(raw)?).await),
            "host_merge" => done(host_merge::host_merge(s, args(raw)?).await),
            "registry_host_update" => done(registry_person::registry_host_update(s, args(raw)?).await),
            "registry_host_delete_info" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                }
                done(registry_person::registry_host_delete_info(s, args::<A>(raw)?.host_id).await)
            }
            "registry_host_delete" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    confirm_name: String,
                }
                let a: A = args(raw)?;
                done(registry_person::registry_host_delete(s, a.host_id, a.confirm_name).await)
            }
            "registry_targets_list" => {
                #[derive(Deserialize)]
                struct A {
                    #[serde(default = "yes")]
                    discover: bool,
                }
                done(registry_targets::registry_targets_list(s, args::<A>(raw)?.discover).await)
            }
            "registry_context_link" => done(registry_targets::registry_context_link(s, args(raw)?).await),
            "registry_profile_link" => done(registry_targets::registry_profile_link(s, args(raw)?).await),
            "registry_target_place" => done(registry_targets::registry_target_place(s, args(raw)?).await),
            "registry_target_scope_set" => done(registry_targets::registry_target_scope_set(s, args(raw)?).await),
            "registry_target_unplace" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    record_id: String,
                    system_id: String,
                }
                let a: A = args(raw)?;
                done(registry_targets::registry_target_unplace(s, a.record_id, a.system_id).await)
            }
            "registry_target_production_set" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    record_id: String,
                    #[serde(default)]
                    system_id: Option<String>,
                    production: bool,
                }
                let a: A = args(raw)?;
                done(registry_targets::registry_target_production_set(s, a.record_id, a.system_id, a.production).await)
            }
            "registry_target_check" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    record_id: String,
                    #[serde(default)]
                    binding: Option<String>,
                }
                let a: A = args(raw)?;
                done(registry_targets::registry_target_check(s, a.record_id, a.binding).await)
            }
            "registry_target_collect" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    record_id: String,
                    #[serde(default)]
                    system_id: Option<String>,
                }
                let a: A = args(raw)?;
                done(registry_targets::registry_target_collect(s, a.record_id, a.system_id).await)
            }
            "registry_target_delete_info" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    record_id: String,
                }
                done(registry_targets::registry_target_delete_info(s, args::<A>(raw)?.record_id).await)
            }
            "registry_target_delete" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    record_id: String,
                    confirm_name: String,
                }
                let a: A = args(raw)?;
                done(registry_targets::registry_target_delete(s, a.record_id, a.confirm_name).await)
            }
            "kb_overview" => done(kb_view::kb_overview(s).await),
            "kb_document" => {
                let a: Target = args(raw)?;
                done(kb_view::kb_document(s, a.kind, a.id).await)
            }
            "kb_facts" => {
                let a: Target = args(raw)?;
                done(kb_view::kb_facts(s, a.kind, a.id).await)
            }
            "kb_notes" => {
                #[derive(Deserialize)]
                struct A {
                    kind: String,
                    id: String,
                    #[serde(default)]
                    system: Option<String>,
                }
                let a: A = args(raw)?;
                done(kb_view::kb_notes(s, a.kind, a.id, a.system).await)
            }
            "kb_note_add" => {
                #[derive(Deserialize)]
                struct A {
                    kind: String,
                    id: String,
                    #[serde(default)]
                    system: Option<String>,
                    #[serde(flatten)]
                    fields: notes::Fields,
                }
                let a: A = args(raw)?;
                done(notes::kb_note_add(s, a.kind, a.id, a.system, a.fields).await)
            }
            "kb_note_edit" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    note_id: String,
                    revision: u32,
                    #[serde(flatten)]
                    fields: notes::Fields,
                }
                let a: A = args(raw)?;
                done(notes::kb_note_edit(s, a.note_id, a.revision, a.fields).await)
            }
            "kb_note_delete" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    note_id: String,
                    revision: u32,
                }
                let a: A = args(raw)?;
                done(notes::kb_note_delete(s, a.note_id, a.revision).await)
            }
            "kb_settings_get" => {
                let a: Target = args(raw)?;
                done(kb_view::kb_settings_get(s, a.kind, a.id))
            }
            "kb_settings_set" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    kind: String,
                    id: String,
                    disabled: Vec<String>,
                    collection_disabled: bool,
                }
                let a: A = args(raw)?;
                done(kb_view::kb_settings_set(s, a.kind, a.id, a.disabled, a.collection_disabled))
            }
            "host_access" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    #[serde(default)]
                    include_retired: bool,
                }
                let a: A = args(raw)?;
                done(access_probe::host_access_command(s, a.host_id, a.include_retired).await)
            }
            "kb_access_set" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    protocol: String,
                    #[serde(default)]
                    id: Option<String>,
                    #[serde(default)]
                    basis: Option<String>,
                    #[serde(flatten)]
                    fields: access::Fields,
                }
                let a: A = args(raw)?;
                done(access::kb_access_set(s, a.host_id, a.protocol, a.id, a.fields, a.basis).await)
            }
            "kb_access_confirm" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    protocol: String,
                    id: String,
                    fact_ids: Vec<String>,
                }
                let a: A = args(raw)?;
                done(access::kb_access_confirm(s, a.host_id, a.protocol, a.id, a.fact_ids).await)
            }
            "kb_access_retire" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    protocol: String,
                    id: String,
                }
                let a: A = args(raw)?;
                done(access::kb_access_retire(s, a.host_id, a.protocol, a.id).await)
            }
            // It cannot be undone, so it is the person's own act in the window.
            "kb_access_delete" if link.is_none() => Err(ApiError::new("window_only")),
            "kb_access_delete" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    protocol: String,
                    id: String,
                }
                let a: A = args(raw)?;
                done(access::kb_access_delete(s, a.host_id, a.protocol, a.id).await)
            }
            "access_check" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    protocol: String,
                    id: String,
                }
                let a: A = args(raw)?;
                done(access_probe::access_check(s, a.host_id, a.protocol, a.id).await)
            }
            "access_probe_defaults" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    #[serde(default)]
                    protocols: Option<Vec<String>>,
                    #[serde(default)]
                    auto: bool,
                }
                let a: A = args(raw)?;
                done(access_probe::access_probe_defaults(s, a.host_id, a.protocols, a.auto).await)
            }
            "access_check_target" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    protocol: String,
                    #[serde(default)]
                    address: Option<String>,
                    #[serde(default)]
                    port: Option<i64>,
                    #[serde(default)]
                    display: Option<i64>,
                    #[serde(default)]
                    url: Option<String>,
                    #[serde(default)]
                    via_tunnel: bool,
                    #[serde(default)]
                    serial_port: Option<String>,
                }
                let a: A = args(raw)?;
                done(access_probe::access_check_target(s, a.protocol, a.address, a.port, a.display, a.url, a.via_tunnel, a.serial_port).await)
            }
            "access_probe_target" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    addresses: Vec<String>,
                    #[serde(default)]
                    protocols: Option<Vec<String>>,
                }
                let a: A = args(raw)?;
                done(access_probe::access_probe_target(s, a.addresses, a.protocols).await)
            }
            "access_probe_suggest" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    host_id: String,
                    core: String,
                    results: Vec<access_probe::PortResult>,
                }
                let a: A = args(raw)?;
                done(access_probe::access_probe_suggest(s, a.host_id, a.core, a.results).await)
            }
            "incidents_list" => {
                #[derive(Deserialize)]
                struct A {
                    #[serde(default)]
                    filter: Option<inbox::Filter>,
                    #[serde(default)]
                    workspace: Option<String>,
                }
                let a: A = args(raw)?;
                done(inbox::incidents_list(s, &self.facets, a.filter, a.workspace).await)
            }
            "incidents_counts" => {
                #[derive(Deserialize)]
                struct A {
                    #[serde(default)]
                    workspace: Option<String>,
                }
                done(inbox::incidents_counts(s, &self.facets, args::<A>(raw)?.workspace).await)
            }
            // Shows a detected secret, so only to a window: an agent has no link, and a caller that is none does not get it
            // either, whatever way it came.
            "incident_evidence" if link.is_none() => Err(ApiError::new("window_only")),
            "incident_evidence" => done(inbox::incident_evidence(s, &args::<Id>(raw)?.id)),
            "incident_confirm" => done(inbox::incident_confirm(s, args::<Id>(raw)?.id)),
            // It can let a blocked prompt pass (`secret_prompts.rs`), which only the person may do.
            "incident_dismiss" if link.is_none() => Err(ApiError::new("window_only")),
            "incident_dismiss" => done(inbox::incident_dismiss(s, args::<Id>(raw)?.id)),
            "incident_reopen" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct A {
                    id: String,
                    decided_at: String,
                }
                let a: A = args(raw)?;
                done(inbox::incident_reopen(s, &a.id, &a.decided_at))
            }
            // ---- the issues of all systems
            "issues_list" => done(issues::issues_list(s, args(raw)?).await),
            "issues_counts" => {
                #[derive(Deserialize)]
                struct A {
                    #[serde(default)]
                    workspace: Option<String>,
                }
                done(issues::issues_counts(s, args::<A>(raw)?.workspace).await)
            }
            "issues_revision" => done(issues::issues_revision(s).await),
            "issue_show" => {
                let a: issues::IssueRef = args(raw)?;
                done(issues::issue_show(s, a.target, a.id).await)
            }
            "issue_create" => done(issues::issue_create(s, args(raw)?).await),
            "issue_update" => done(issues::issue_update(s, args(raw)?).await),
            "issue_comment" => done(issues::issue_comment(s, args(raw)?).await),
            "issue_close" => done(issues::issue_close(s, args(raw)?).await),
            "issue_reopen" => done(issues::issue_reopen(s, args(raw)?).await),
            "issue_dep_add" => done(issues::issue_dep_add(s, args(raw)?).await),
            "issue_dep_remove" => done(issues::issue_dep_remove(s, args(raw)?).await),
            _ => Err(ApiError::new("unknown_command")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::NoUi;

    fn commands() -> Commands {
        let manager = Arc::new(Manager::new(Vec::new(), std::path::PathBuf::from("/")));
        let gate = Gate::new(true);
        let dir = std::env::temp_dir().join(format!("partnerit-dispatch-test-{}", std::process::id()));
        let services = Services::new(crate::services::ServicesConfig {
            ui: Arc::new(NoUi),
            gate: gate.clone(),
            manager: manager.clone(),
            data_dir: dir.join("data"),
            runtime_dir: dir.join("run"),
            resource_dir: None,
            program: dir.join("bin/partnerit-core"),
            core: crate::services::test_core(),
            standalone: true,
            hooks: Default::default(),
            kube: None,
        });
        crate::rt::block_on(manager.start()).unwrap();
        Commands { services, manager, gate, facets: Arc::new(FacetCache::default()) }
    }

    fn raw(text: &str) -> Box<RawValue> {
        RawValue::from_string(text.to_string()).unwrap()
    }

    /// Every command of the list is known (its arguments may be wrong, its services may not run, but it is never
    /// `unknown_command`), the list has the commands of the window, and a name outside it is unknown.
    #[test]
    fn every_command_is_reachable_by_name() {
        let c = commands();
        assert_eq!(COMMANDS.len(), 202);
        let unique: std::collections::BTreeSet<&str> = COMMANDS.iter().copied().collect();
        assert_eq!(unique.len(), 202);
        crate::rt::block_on(async {
            for name in COMMANDS {
                // Commands that would start work or wait for it are not run here: the empty object of arguments is
                // wrong for each of them, which is enough to show the name is known.
                let r = c.call(name, &raw(r#"{"__no_such_argument": true}"#)).await;
                if let Err(e) = &r {
                    assert_ne!(e.code, "unknown_command", "{name}");
                }
            }
            assert_eq!(c.call("no_such_command", &raw("{}")).await.err().map(|e| e.code), Some("unknown_command"));
        });
    }

    /// The answers about machines that may be clones and the person's PowerShell are the person's: a call that is not a window's
    /// link (an agent's tool call) is refused, a window's call is not.
    #[test]
    fn what_only_the_person_may_do_is_for_the_window_only() {
        let c = commands();
        crate::rt::block_on(async {
            for name in ["host_questions", "host_question_answer", "host_address_split", "host_address_accept", "host_address_remove", "host_move_preview", "host_move", "host_merge_info", "host_merge", "rdp_powershell_view", "rdp_powershell_start", "rdp_powershell_run", "rdp_powershell_password", "secret_prompts_pending", "secret_prompt_answer", "incident_dismiss", "kb_access_delete"] {
                assert_eq!(c.call_from(None, name, &raw("{}")).await.err().map(|e| e.code), Some("window_only"), "{name}");
                assert_ne!(c.call_from(Some(1), name, &raw("{}")).await.err().map(|e| e.code), Some("window_only"), "{name}");
            }
        });
    }

    #[test]
    fn arguments_keep_the_names_the_page_writes_and_stream_commands_name_their_method() {
        let c = commands();
        crate::rt::block_on(async {
            // camelCase, as the page writes it; the snake_case form is the wrong shape.
            let e = c.call("registry_lookup_host", &raw(r#"{"host_id":"h"}"#)).await.err().unwrap();
            assert_eq!(e.code, "invalid_arguments");
            let e = c.call("registry_lookup_host", &raw(r#"{"hostId":"h"}"#)).await.err().unwrap();
            assert_ne!(e.code, "invalid_arguments", "{e:?}");
            let e = c.call("terminal_subscribe", &raw("{}")).await.err().unwrap();
            assert_eq!((e.code, e.data["method"].as_str()), ("stream_command", Some("terminal.attach")));
            let e = c.call("web_view_open", &raw("{}")).await.err().unwrap();
            assert_eq!((e.code, e.data["method"].as_str()), ("stream_command", Some("view.open")));
            // A command without arguments takes `null`, and its result is JSON.
            let r = c.call("tools_status", &raw("null")).await.unwrap();
            let v: serde_json::Value = serde_json::from_str(r.get()).unwrap();
            assert!(v.get("state").is_some(), "{v}");
        });
    }
}
