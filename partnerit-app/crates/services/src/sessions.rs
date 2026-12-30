//! The sessions panel's data and commands (work package 1.9, the counterpart of the owner's `ai-sesje` mod): every SSH,
//! RDP, VNC and web session of the window (and the SSH tunnels of the VNC sessions) with who holds it and what it is doing, the user's pause ("take the keyboard") and
//! the view of a session's terminal in a tab.
//!
//! The data comes from the application's own state (`partnerit-ssh`'s and `partnerit-rdp-tools`' session lists, the
//! leases, the job records, the registry of hosts and systems, the agent launches), not from tmux or log files as in
//! the original. Rows carry summaries only: the last command is the same redacted text the audit record holds, a job
//! is shown with its redacted command; no output and no secret is in the event.
//!
//! # Rows by kind
//!
//! Every row has the fields of [`SessionRow`]; `kind` says which layer it belongs to and which commands act on it.
//! SSH and RDP sessions may have the same `name` (`ai-<host>`): the page keys rows by `kind` and `name` (a VNC session
//! and its tunnel have the same name and kinds `vnc` and `tunnel`).
//! - `ssh` (SSH sessions): commands `session_pause`, `session_resume`, `session_disconnect`, `session_view` (a terminal
//!   tab, `terminals.rs`) and `session_takeover({name, conversation})`, which gives the session to one of the window's
//!   agents as `rdp_session_takeover` does (`rdp.rs`; same answer, same errors). `desktop` is absent. The person's own sessions (`user-<host>`, opened with `user_ssh_open`,
//!   job-w646.3) carry `person` ([`PersonView`]: whose it is, who asked for it, whom it was handed to) and the command
//!   `session_take_back`; their terminal tab takes the person's input while the person holds the session. `person` is
//!   null on every other row.
//! - `rdp` (RDP sessions of the agents, work package 2.3): commands `rdp_session_pause`, `rdp_session_resume`,
//!   `rdp_session_takeover`, `rdp_session_disconnect` (`rdp.rs`), and the desktop view `rdp_view_open` /
//!   `rdp_view_ack` / `rdp_view_input` / `rdp_view_close` (`rdp_view.rs`). How the fields are filled:
//!   `target` is `host:port`; `host` the server's name from its certificate (Windows puts the computer name there),
//!   else the address; `systems` is empty (the registry does not record RDP hosts yet); `account` the account the
//!   agent named (`DOMAIN\account` for a domain account); `phase` is `ready` (`closed` only in the moment it ends: an
//!   ended session leaves the list); `state` is `READY`, `PAUSED` (the user has control; `paused` says who and since
//!   when; an agent may pause itself, then `by` is `agent`) or `ENDED`; `holder` and `lease_left_secs` as for SSH;
//!   `jobs` is empty and `last_command` absent (an `exec` runs in the PowerShell worker, whose state is `powershell` and
//!   whose commands `rdp_powershell_view` lists, `rdp_powershell.rs`); `desktop` is the desktop size. The person's own RDP sessions (`user-<host>`, opened with `user_rdp_open`,
//!   job-w646.5) carry `person` as SSH's do (`logged_in` is always true: a desktop is listed once connected;
//!   `host_differs` when the certificate is not the registry's for the chosen host) and the command
//!   `session_take_back` with `kind: "rdp"`; their view takes the person's input while the person holds the session.
//!   `rdp_session_takeover` refuses them (a hand-over only answers an agent's `session_request`).
//! - `vnc` (VNC sessions of the agents, work package 3.3): commands `vnc_session_pause`, `vnc_session_resume`,
//!   `vnc_session_takeover`, `vnc_session_disconnect` (`vnc.rs`), and the desktop view `vnc_view_open` / `vnc_view_ack` /
//!   `vnc_view_input` / `vnc_view_close` (`vnc_view.rs`). `name` is `ai-<host>-vnc-<port>` (with a tunnel, the host is
//!   the SSH host's). `target` is the VNC server as the agent named it, `host:port` (as the SSH host sees it when
//!   tunnelled); `host` the desktop's name from the server, else the address; `systems` is empty; `account` is empty
//!   (VNC has no account of its own: an Apple server's account is asked in the question, not shown here); `phase`,
//!   `state` (`READY`, `PAUSED`, `ENDED`), `holder`, `lease_left_secs`, `paused`, `jobs` (empty), `last_command`
//!   (absent) and `desktop` as for RDP. `vnc` says how the session is protected: `tunnelled` (the route to the SSH host
//!   is encrypted; VNC itself never is), `via` (`account@host:port` of the SSH end) and `security` (what the server
//!   asked for: `None`, `VNC authentication` or `Apple Remote Desktop`; the page should warn about `None` and about a
//!   direct, unencrypted connection: `route` is `direct (loopback)` or, since the owner's decision 5 of 2026-12-15
//!   allows a direct connection to any address through the core, `direct (not encrypted)`). The person's own VNC
//!   sessions (`user-<host>-vnc-<port>`, opened with `user_vnc_open`, job-w646.5) carry `person` (`host_differs` is
//!   always false) and `session_take_back` with `kind: "vnc"`, as the RDP ones.
//! - `web` (web sessions of the agents, work package 8.3): commands `web_session_pause`, `web_session_resume`,
//!   `web_session_takeover`, `web_session_disconnect` (`web.rs`), the page's view `web_view_open` / `web_view_ack` /
//!   `web_view_input` / `web_view_resize` / `web_view_close` and the window's own drop-down list and dialog answers
//!   (`web_view.rs`). `name` is `ai-web-<host>[-<port>]` (or the agent's own `ai-...` name). `target` is the origin of
//!   the current tab's page (`https://host:port`), `host` its host (and port); `systems` is empty; `account` is
//!   empty; `phase` is `ready` (`closed` only in the moment it ends), `state` `READY`, `PAUSED` (the user has control;
//!   `paused` says who and since when) or `ENDED`; `holder` and `lease_left_secs` as for SSH; `jobs` is empty and
//!   `last_command` absent; `desktop` is the size of the picture of the page's view (the viewport the settings give; the
//!   view follows the panel after `web_view_resize`). `web` is the page: `origin`, `url` (origin and path, never a
//!   query or a fragment), `title`, `purpose` (what the agent opened the session for), `tabs` (every tab with `tab` (an
//!   identifier), `url`, `title` and `current`, which tab the agents act on and the view shows) and `dialog` (`{kind,
//!   message, default_prompt}` while a script dialog waits for an answer, else null), `certificate_refused` (`{origin,
//!   url, error, reason}` while the current tab has no page because its certificate was not accepted, else null; `reason`
//!   is `unreadable` (the core could not read it, so nobody was asked), `timeout` (nobody answered), `refused` (the person
//!   did), `no_window` (nobody could be asked) or `differs` (the page came with another certificate than the one checked);
//!   it goes when a page is loaded or another one is asked for), `placement`, and `via` and
//!   `via_remote` (job-vygv: `account@host:port` of the SSH host the panel is reached through and the panel's
//!   `host:port` as that host sees it; null for a direct session), and `kubernetes` and `kubernetes_forward` (job-kps7:
//!   the context and `<namespace>/<service|pod>/<name>:<port>` of the core's port-forward; null otherwise), and `aws_ssm`
//!   and `aws_ssm_forward` (job-m9st: the AWS profile and `<instance>[/<host>]:<port>` of the core's Session Manager port
//!   forward; null otherwise), and `gcp_iap` and `gcp_iap_forward` (job-3ie8: the Google Cloud project and
//!   `<zone>/<instance>:<port>` of the core's IAP TCP forward; null otherwise), and `azure_bastion` and
//!   `azure_bastion_forward` (job-jh8v: the Azure subscription and `<bastion group>/<bastion>/<VM group>/<VM>:<port>` of
//!   the core's Azure Bastion tunnel; null otherwise), and `tunnel_state` ([`WebTunnelState`], job-kti1: whether that
//!   tunnel is open, its restarts, and the codes of why it failed or ended; null without one). A session that is gone
//!   because its tunnel ended on its own, and one an agent asked for whose forward the core could not open, keep an `ENDED`
//!   row (`phase` `closed`) for five minutes, until a session of that name is opened, or until
//!   `web_session_disconnect`, which only takes the row away then. Titles, URLs, purposes and
//!   dialog texts are the page's own and are redacted for secrets like every other text of a row. The person's own
//!   web sessions (`user-web-<host>`, opened with `user_web_open`, job-w646.6) carry `person` as the SSH ones do
//!   (`host_differs` is always false; `logged_in` means the first page loaded) and the command `session_take_back`
//!   with `kind: "web"`; while the person holds such a session it is `PAUSED` with `paused.by` the person (the person
//!   has control: the view takes their input, address bar and tabs), and after a hand-over it is `READY` with the
//!   agent as `holder`.
//! - `tunnel` (the SSH tunnel of a tunnelled VNC or web session, from `SshManager::forwards()`, and the core's
//!   `kubectl port-forward` of a web session's `kubernetes`, job-kps7, with `tunnel.kind` `kubernetes`, `target` the
//!   context, `account` empty, `tunnel.remote` `<namespace>/<service|pod>/<name>:<port>`; and the core's Session Manager
//!   port forward of a web session's `aws_ssm`, job-m9st, with `tunnel.kind` `aws_ssm`, `target` the AWS profile,
//!   `account` empty, `tunnel.remote` `<instance>[/<host>]:<port>`; and the core's IAP TCP forward of a web session's
//!   `gcp_iap`, job-3ie8, with `tunnel.kind` `gcp_iap`, `target` the project id, `account` empty, `tunnel.remote`
//!   `<zone>/<instance>:<port>`; and the core's Azure Bastion tunnel of a web session's `azure_bastion`, job-jh8v, with
//!   `tunnel.kind` `azure_bastion`, `target` the subscription id, `account` empty, `tunnel.remote`
//!   `<bastion group>/<bastion>/<VM group>/<VM>:<port>`): `name` is the
//!   session's name (the page shows the two together); `target` is `account@host:port` of the SSH end, `host` its host, `account`
//!   its account; for the core's own forwards `host` is what they reach, by its own name and port (`grafana:3000`,
//!   job-r56o), which titles the row. `phase` is `ready` and `state` `OPEN` (a closed tunnel leaves the list); a core's own
//!   forward that is still being opened, for a session that has no row yet, has `phase` `connecting`, `state` `CONNECTING`
//!   and an empty `tunnel.local`. No holder. It ends with its session, and a session ends when its tunnel does; the one
//!   command is `web_session_disconnect` with its `name`, which stops an open that has not finished.
//!   `tunnel` has `local` (on this machine: the path of the Unix socket in the private runtime directory on Unix since job-rrg.3, `127.0.0.1:<port>` on Windows) and
//!   `remote` (`host:port` as the SSH host sees it). A tunnel row may appear before its VNC row (the tunnel is up while
//!   the password question is open) and stays until the tunnel is closed.
//!
//! The `sessions` event is sent when the list changes. The watcher looks at it every second and on every host event
//! (a tool call), because a lease that runs out or a command that returns is not an event of its own.

use crate::agents::Agents;
use crate::pty_host::Manager;
use crate::error::ApiError;
use crate::services::{Running, Services};
use crate::terminals::Term;
use crate::rdp::RdpLayer;
use partnerit_console::ConsoleManager;
use partnerit_identity::ConversationId;
use crate::vnc::VncLayer;
use partnerit_rdp_tools::{RdpManager, SessionInfo as RdpSessionInfo};
use partnerit_ssh::{Fail, ForwardInfo, SessionInfo, SshManager};
use partnerit_systems::{Evidence, Registry};
use crate::workspaces::{Places, WorkspaceRef};
use partnerit_vnc_tools::{SessionInfo as VncSessionInfo, VncManager};
use partnerit_web_tools::{SessionInfo as WebSessionInfo, TunnelInfo, WebManager};
use crate::web::WebLayer;
use serde::Serialize;
use serde_json::json;
use std::sync::{Arc, Weak};
use std::time::Duration;
use crate::ui::{self, UiPort};

/// The event that carries the sessions to the page.
pub const EVENT: &str = "sessions";
const TICK: Duration = Duration::from_secs(1);
/// After a change of a web session (a tab the page opened, closed or switched, a title or an address) the list is
/// sent once this time has passed, not at once: a burst of navigation events makes one `sessions` event. The tick
/// stays as the fallback.
const WEB_DEBOUNCE: Duration = Duration::from_millis(100);
/// The longest text of the other side in a row, in characters: a desktop's or a machine's name, an address, a title, a
/// dialog's text. Every change of any session sends all rows as one event, so no single text may decide its size.
const REMOTE_TEXT_CHARS: usize = 1000;
/// The same for the address and the title of a tab, of which a row has up to [`MAX_TABS`].
const TAB_TEXT_CHARS: usize = 300;
/// The most tabs a row lists; a page opens tabs by itself. The current one is always among them.
const MAX_TABS: usize = 100;

/// A text of the other side for a row: without secrets, and of a bounded length.
pub(crate) fn remote_text(text: &str) -> String {
    crate::handover::cut(&partnerit_secrets::redact(text).text, REMOTE_TEXT_CHARS)
}

/// A text of a page for a row: `typed` takes out what the person typed as a secret in the session (a page may repeat it),
/// then what looks like a secret by itself goes. Cut only after that: the part of a secret before a cut is found by neither.
pub(crate) fn page_text(text: &str, max: usize, typed: impl Fn(&str) -> String) -> String {
    crate::handover::cut(&partnerit_secrets::redact(&typed(text)).text, max)
}

/// The tabs a row lists, in their order.
fn listed_tabs(tabs: Vec<WebTabView>) -> Vec<WebTabView> {
    let current = tabs.iter().position(|t| t.current).filter(|i| *i >= MAX_TABS);
    let first = if current.is_some() { MAX_TABS - 1 } else { MAX_TABS };
    tabs.into_iter().enumerate().filter(|(i, _)| *i < first || Some(*i) == current).map(|(_, t)| t).collect()
}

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
    /// The workspace the agent was started in, with its name; `None` for an agent without one and for a holder that is not
    /// a launch of this window.
    pub workspace: Option<WorkspaceRef>,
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

/// The desktop of an RDP or VNC session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesktopView {
    pub width: u16,
    pub height: u16,
}

/// How a VNC session is protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VncView {
    /// True when the session runs through an SSH tunnel.
    pub tunnelled: bool,
    /// `account@host:port` of the SSH end of the tunnel.
    pub via: Option<String>,
    /// `None`, `VNC authentication` or `Apple Remote Desktop`.
    pub security: &'static str,
}

/// A tab of a web session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebTabView {
    pub tab: String,
    /// Origin and path.
    pub url: String,
    pub title: String,
    /// The tab the agents act on and the view shows.
    pub current: bool,
}

/// A script dialog waiting for an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebDialogView {
    /// The answer names it, so that it does not reach another dialog.
    pub number: u64,
    /// The site that opened it, when it is not the page the person sees.
    pub origin: Option<String>,
    /// `alert`, `confirm`, `prompt` or `beforeunload`.
    pub kind: String,
    pub message: String,
    pub default_prompt: String,
}

/// The page a web session's current tab did not get because of its certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebCertificateView {
    pub origin: String,
    /// Origin and path of that page: what `web_user_navigate` opens to try again.
    pub url: String,
    /// The browser's error name (`ERR_CERT_AUTHORITY_INVALID`), or `ERR_CERT_DIFFERS_FROM_CHECK`.
    pub error: String,
    /// `unreadable`, `timeout`, `refused`, `no_window` or `differs`.
    pub reason: &'static str,
}

/// The page of a web session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebPageView {
    pub origin: String,
    pub url: String,
    pub title: String,
    pub purpose: String,
    pub tabs: Vec<WebTabView>,
    pub dialog: Option<WebDialogView>,
    /// Set while the current tab has no page because its certificate was not accepted.
    pub certificate_refused: Option<WebCertificateView>,
    /// Where the browser runs: `core` (the core's computer) or `local` (the window's computer, every connection through
    /// the core).
    pub placement: &'static str,
    /// The SSH tunnel the panel is reached through (`via`, job-vygv): `account@host:port` of the SSH end; null for a
    /// direct session. The tunnel has its own `tunnel` row with the session's name, as a tunnelled VNC session's has.
    pub via: Option<String>,
    /// The panel's `host:port` as the SSH host sees it; null without a tunnel.
    pub via_remote: Option<String>,
    /// The kubectl context of the core's `kubectl port-forward` the panel is reached through (`kubernetes`, job-kps7);
    /// null otherwise. The forward has its own `tunnel` row with the session's name.
    pub kubernetes: Option<String>,
    /// What it forwards to: `<namespace>/<service|pod>/<name>:<port>`; null without one.
    pub kubernetes_forward: Option<String>,
    /// The AWS profile of the core's Session Manager port forward the panel is reached through (`aws_ssm`, job-m9st);
    /// null otherwise. The forward has its own `tunnel` row with the session's name.
    pub aws_ssm: Option<String>,
    /// What it forwards to: `<instance>:<port>` or `<instance>/<host>:<port>`; null without one.
    pub aws_ssm_forward: Option<String>,
    /// The Google Cloud project of the core's IAP TCP forward the panel is reached through (`gcp_iap`, job-3ie8); null
    /// otherwise. The forward has its own `tunnel` row with the session's name.
    pub gcp_iap: Option<String>,
    /// What it forwards to: `<zone>/<instance>:<port>`; null without one.
    pub gcp_iap_forward: Option<String>,
    /// The Azure subscription of the core's Azure Bastion tunnel the panel is reached through (`azure_bastion`,
    /// job-jh8v); null otherwise. The tunnel has its own `tunnel` row with the session's name.
    pub azure_bastion: Option<String>,
    /// What it forwards to: `<bastion group>/<bastion>/<VM group>/<VM>:<port>`; null without one.
    pub azure_bastion_forward: Option<String>,
    /// How the tunnel is, whichever of the five it is; null without one (job-kti1).
    pub tunnel_state: Option<WebTunnelState>,
}

/// The state of a web session's tunnel, in codes: the page has the words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebTunnelState {
    /// `open`; `ended` (it ended on its own and the session with it); `failed` (it could not be opened, so there never was
    /// a session). The last two only in a row whose `state` is `ENDED`.
    pub state: &'static str,
    /// How often the core started its own forward again within `restart_window_secs`, counted when the last restart began;
    /// 0: never. An SSH tunnel is not started again.
    pub restarts: u32,
    /// The most restarts within `restart_window_secs` (the end after them is final); null when `restarts` is 0.
    pub restart_limit: Option<u32>,
    pub restart_window_secs: Option<u64>,
    /// Why the forward's program had ended before the last restart, a code of its records.
    pub restart_reason: Option<String>,
    /// When the last restart began (the core's clock).
    pub restarted_at_ms: Option<u64>,
    /// `ended`: `restarts_exhausted`, `restart_failed` or `ended`. `failed`: the code of the forward's `*_forward_failed`
    /// record.
    pub reason: Option<String>,
    /// `ended`: why the end was final, when it is known, a code of the forward's records: why its program could not be started
    /// again (`restart_failed`), else why it ended the last time.
    pub cause: Option<String>,
    /// When it ended or failed (the core's clock).
    pub ended_at_ms: Option<u64>,
}

fn tunnel_state(t: &TunnelInfo) -> WebTunnelState {
    let (r, e) = (t.restarts.as_ref(), t.end.as_ref());
    WebTunnelState {
        state: match e {
            None => "open",
            Some(e) if e.failed => "failed",
            Some(_) => "ended",
        },
        restarts: r.map_or(0, |r| r.count),
        restart_limit: r.map(|r| r.limit),
        restart_window_secs: r.map(|r| r.window_secs),
        restart_reason: r.map(|r| r.reason.clone()),
        restarted_at_ms: r.map(|r| r.at_ms),
        reason: e.map(|e| e.code.clone()),
        cause: e.and_then(|e| e.cause.clone()),
        ended_at_ms: e.map(|e| e.at_ms),
    }
}

/// The tunnel of a VNC or web session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunnelView {
    /// `ssh` (an SSH forward), `kubernetes` (the core's `kubectl port-forward` of a web session, job-kps7) or `aws_ssm` (the
    /// core's Session Manager port forward of a web session, job-m9st) or `gcp_iap` (the core's IAP TCP forward of a web
    /// session, job-3ie8) or `azure_bastion` (the core's Azure Bastion tunnel of a web session, job-jh8v).
    pub kind: &'static str,
    /// `127.0.0.1:<port>` on this machine (or the path of the SSH forward's Unix socket); empty while it is being opened.
    pub local: String,
    /// `host:port` as the SSH host sees it; `<namespace>/<service|pod>/<name>:<port>` for `kubernetes`;
    /// `<instance>[/<host>]:<port>` for `aws_ssm`; `<zone>/<instance>:<port>` for `gcp_iap`;
    /// `<bastion group>/<bastion>/<VM group>/<VM>:<port>` for `azure_bastion`.
    pub remote: String,
    /// The web session of this name is still being opened and has no row yet: `web_session_disconnect` with the row's name
    /// stops it, and its tunnel with it. Also while the tunnel itself is open already (the browser starts). False for the
    /// tunnel of a VNC session.
    pub session_opening: bool,
}

/// The custody of the person's own SSH, RDP or VNC session (design job-w646.1, 6.4).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PersonView {
    /// `yours` (the person holds it and nobody asked), `requested` (a conversation asked for it: `request`) or
    /// `with_agent` (the person handed it to `delegate`; `session_take_back` ends that).
    pub custody: &'static str,
    /// The person who holds it (the window's signed-in user).
    pub by: String,
    pub delegate: Option<HolderView>,
    /// The oldest open request.
    pub request: Option<HolderView>,
    /// How many requests are open.
    pub requests: usize,
    /// The registry host the person opened it from, when they did.
    pub host_id: Option<String>,
    /// The host's key is not among the registry's fingerprints for the chosen host: a warning, not a refusal.
    pub host_differs: bool,
    /// How the key of this connection compares with the recorded ones: `expected`, `differs` or `unverified` (the core knows
    /// no key of this connection, so `ssh` may have accepted one without a question). Absent when there is nothing to
    /// say: before the login, without a recorded key, and for a session whose kind does not tell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_key: Option<&'static str>,
    /// The login finished (a prompt was seen or the person typed).
    pub logged_in: bool,
    /// The login is proved: for SSH a prompt was seen, or `ssh` said that the login is over and a menu or
    /// another program waits (the person's typing alone also sets `logged_in`); else as `logged_in`. The window follows an attempt to connect until this is true.
    pub prompt_seen: bool,
}

fn person_view(agents: &Agents, p: &partnerit_ssh::PersonInfo) -> PersonView {
    let view = person_view_of(&|c| holder_view(agents, c), &p.by, p.delegate.as_ref(), &p.requests, p.host_id.clone(), p.host_differs, p.logged_in);
    PersonView { prompt_seen: p.prompt_seen, host_key: p.host_key.map(partnerit_ssh::HostKey::as_str), ..view }
}

/// The custody of a person session of any kind. For a web session `host_differs` is false (a page has no host key)
/// and `logged_in` says that the first page loaded (whether the person logged in to the panel is the page's business).
fn person_view_of(
    holder: &dyn Fn(&ConversationId) -> HolderView,
    by: &str,
    delegate: Option<&ConversationId>,
    requests: &[ConversationId],
    host_id: Option<String>,
    host_differs: bool,
    logged_in: bool,
) -> PersonView {
    let custody = if delegate.is_some() {
        "with_agent"
    } else if !requests.is_empty() {
        "requested"
    } else {
        "yours"
    };
    PersonView {
        custody,
        by: by.to_string(),
        delegate: delegate.map(holder),
        request: requests.first().map(holder),
        requests: requests.len(),
        host_id,
        host_differs,
        host_key: host_differs.then_some("differs"),
        logged_in,
        prompt_seen: logged_in,
    }
}

/// One session as the panel shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionRow {
    /// `ssh`, `rdp`, `vnc`, `web`, `console` or `tunnel`.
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
    /// The library's state. SSH: `READY`, `BUSY`, `BLOCKED`, `CONNECTING`, `CLOSED`; RDP, VNC, web and consoles: `READY`, `PAUSED`,
    /// `ENDED`; a tunnel: `OPEN` or `CONNECTING`.
    pub state: &'static str,
    /// SSH only: the login ended in a menu or another program of the server, and no shell has been found yet (`state` is `BUSY`).
    pub no_shell: bool,
    /// With `no_shell`, what is on the screen: `program` (a menu, a question, a full-screen program of the server), `prompt` (one line
    /// that ends as prompts do: most likely a shell whose prompt is not recognised) or `unclear` (the screen does not tell).
    pub no_shell_shows: Option<&'static str>,
    pub holder: Option<HolderView>,
    /// Seconds until the holder's lease runs out when it stays idle; the page counts down from the moment of the event.
    pub lease_left_secs: Option<u64>,
    pub paused: Option<PausedView>,
    pub jobs: Vec<JobView>,
    pub last_command: Option<LastView>,
    /// RDP, VNC and web: the desktop size.
    pub desktop: Option<DesktopView>,
    /// VNC only: how the session is protected.
    pub vnc: Option<VncView>,
    /// Web only: the page.
    pub web: Option<WebPageView>,
    /// Consoles only: the way to the device.
    pub console: Option<ConsoleView>,
    /// Tunnel rows only: the two ends.
    pub tunnel: Option<TunnelView>,
    /// The person's own sessions only (SSH, RDP and VNC): the custody.
    pub person: Option<PersonView>,
    /// RDP only: the PowerShell worker of the session (`rdp_powershell.rs`).
    pub powershell: Option<crate::rdp_powershell::PowerShellView>,
    /// The workspaces of the host the session is to, as they are read now (those of its systems, or its own); empty for a host in
    /// none, and for a session whose host the registry does not know. RDP, VNC and web sessions are matched to the host by
    /// address.
    pub workspaces: Vec<WorkspaceRef>,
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

pub(crate) fn holder_view(agents: &Agents, c: &ConversationId) -> HolderView {
    let id = c.short().to_string();
    if let Some((cli, terminal)) = agents.launch_of(c) {
        return HolderView { kind: "agent", id, cli: Some(cli), terminal: Some(terminal), workspace: agents.workspace_of(c) };
    }
    if agents.is_test_conversation(c) {
        return HolderView { kind: "selftest", id, cli: None, terminal: None, workspace: None };
    }
    HolderView { kind: "other", id, cli: None, terminal: None, workspace: None }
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
///
/// The record is found by the registry's own rule for a connection ([`Registry::lookup`], what `observe` would answer),
/// not by "the first host with this fingerprint or address": two clones share the key, and only the machine name and the
/// address tell them apart. Only a certain answer gives the record's name, systems and workspaces. For every open
/// question (another machine name, several clones, a changed key, an unknown machine) the row says only what the
/// session itself knows: the name its shell reported, else the address it connects to, because the record's words would
/// claim a machine nobody confirmed. A person's own session names the host the person chose.
fn place(ssh: &SshManager, systems: Option<&Registry>, i: &SessionInfo) -> (String, Vec<String>, Option<String>) {
    let (_, target_host) = target_parts(&i.target);
    let from_shell = i.identity.as_deref().and_then(identity_parts).map(|(_, m)| m);
    let evidence = systems.and_then(|_| ssh.host_evidence(&i.name));
    let chosen = i.person.as_ref().and_then(|p| p.host_id.as_deref());
    place_in(systems, evidence.as_ref(), chosen, from_shell, target_host)
}

fn place_in(systems: Option<&Registry>, evidence: Option<&Evidence>, chosen: Option<&str>, from_shell: Option<&str>, target_host: &str) -> (String, Vec<String>, Option<String>) {
    let record = systems.zip(evidence).and_then(|(reg, ev)| reg.lookup(ev).known());
    // A person session has no host evidence before the hand-over (job-w646.3): the host the person chose names it, not
    // one that only an agent's merge put in its place.
    let record = record.or_else(|| systems.zip(chosen).and_then(|(reg, id)| reg.host(&reg.proven_id(id))));
    let host = record.as_ref().and_then(|h| h.shown_name().map(str::to_string)).or_else(|| from_shell.map(remote_text)).unwrap_or_else(|| target_host.to_string());
    let names = record.as_ref().zip(systems).map(|(h, reg)| system_names(reg, &h.id)).unwrap_or_default();
    (host, names, record.map(|h| h.id))
}

/// The names of the systems a host is in, in placement order (none for an unknown host or a host in no system).
fn system_names(registry: &Registry, host_id: &str) -> Vec<String> {
    registry.systems_of(host_id).map(|v| v.into_iter().map(|s| s.name).collect()).unwrap_or_default()
}

/// The rows of every session.
pub fn rows(ssh: &SshManager, agents: &Agents, systems: Option<&Registry>) -> Vec<SessionRow> {
    let ttl = ssh.settings().lease_ttl.as_secs();
    let jobs = ssh.job_records();
    let places = systems.map(Places::of).unwrap_or_default();
    ssh.list()
        .into_iter()
        .map(|i| {
            let (host, systems, host_id) = place(ssh, systems, &i);
            let workspaces = host_id.map(|h| places.refs(&places.host(&h))).unwrap_or_default();
            let (target_user, _) = target_parts(&i.target);
            let account = i.identity.as_deref().and_then(identity_parts).map(|(a, _)| remote_text(a)).unwrap_or_else(|| target_user.to_string());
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
                no_shell: i.no_shell,
                no_shell_shows: i.no_shell_shows,
                holder: i.holder.as_ref().map(|c| holder_view(agents, c)),
                lease_left_secs: i.holder.as_ref().map(|_| ttl.saturating_sub(i.idle_secs)),
                paused: i.paused.as_ref().map(|p| PausedView { by: p.by.clone(), since_ms: p.since_ms }),
                jobs: jobs
                    .iter()
                    .filter(|j| j.session == i.name && !j.ended)
                    .map(|j| JobView { id: j.job.clone(), command: j.command.clone(), state: j.state.clone(), started_ms: j.started_ms })
                    .collect(),
                last_command: i.last_command.as_ref().map(|l| last_view(l, busy)),
                desktop: None,
                vnc: None,
                web: None,
                console: None,
                tunnel: None,
                person: i.person.as_ref().map(|p| person_view(agents, p)),
                powershell: None,
                workspaces,
                name: i.name,
                target: i.target,
            }
        })
        .collect()
}

/// The rows of the RDP sessions.
pub fn rdp_rows(rdp: &RdpManager, agents: &Agents) -> Vec<SessionRow> {
    rdp_rows_with(rdp, |c| holder_view(agents, c))
}

/// [`rdp_rows`] with the holder's view from `holder`.
pub fn rdp_rows_with(rdp: &RdpManager, holder: impl Fn(&ConversationId) -> HolderView) -> Vec<SessionRow> {
    let ttl = rdp.settings().lease_ttl.as_secs();
    rdp.list().into_iter().map(|i| rdp_row(i, ttl, &holder)).collect()
}

fn rdp_row(i: RdpSessionInfo, ttl: u64, holder: &impl Fn(&ConversationId) -> HolderView) -> SessionRow {
    let host = i.server_name.as_deref().map(remote_text).unwrap_or_else(|| i.target.rsplit_once(':').map(|(h, _)| h).unwrap_or(&i.target).trim_matches(['[', ']']).to_string());
    SessionRow {
        kind: "rdp",
        host,
        systems: Vec::new(),
        system_assigned: false,
        account: match &i.domain {
            Some(d) => format!("{d}\\{}", i.account),
            None => i.account.clone(),
        },
        phase: if i.state == "ENDED" { "closed" } else { "ready" },
        state: i.state,
        holder: i.holder.as_ref().map(holder),
        lease_left_secs: i.holder.as_ref().map(|_| ttl.saturating_sub(i.idle_secs)),
        paused: i.paused_by.clone().zip(i.paused_since_ms).map(|(by, since_ms)| PausedView { by, since_ms }),
        jobs: Vec::new(),
        last_command: None,
        desktop: Some(DesktopView { width: i.desktop.0, height: i.desktop.1 }),
        vnc: None,
        web: None,
        console: None,
        tunnel: None,
        person: i.person.as_ref().map(|p| person_view_of(holder, &p.by, p.delegate.as_ref(), &p.requests, p.host_id.clone(), p.host_differs, true)),
        no_shell: false,
        no_shell_shows: None,
        powershell: Some(crate::rdp_powershell::view(&i.powershell, holder)),
        workspaces: Vec::new(),
        name: i.name,
        target: i.target,
    }
}

/// The rows of the VNC sessions.
pub fn vnc_rows(vnc: &VncManager, agents: &Agents) -> Vec<SessionRow> {
    vnc_rows_with(vnc, |c| holder_view(agents, c))
}

/// [`vnc_rows`] with the holder's view from `holder`.
pub fn vnc_rows_with(vnc: &VncManager, holder: impl Fn(&ConversationId) -> HolderView) -> Vec<SessionRow> {
    let ttl = vnc.settings().lease_ttl.as_secs();
    vnc.list().into_iter().map(|i| vnc_row(i, ttl, &holder)).collect()
}

fn vnc_row(i: VncSessionInfo, ttl: u64, holder: &impl Fn(&ConversationId) -> HolderView) -> SessionRow {
    let host = if i.server_name.is_empty() { i.target.rsplit_once(':').map(|(h, _)| h).unwrap_or(&i.target).trim_matches(['[', ']']).to_string() } else { remote_text(&i.server_name) };
    SessionRow {
        kind: "vnc",
        host,
        systems: Vec::new(),
        system_assigned: false,
        account: String::new(),
        phase: if i.state == "ENDED" { "closed" } else { "ready" },
        state: i.state,
        holder: i.holder.as_ref().map(holder),
        lease_left_secs: i.holder.as_ref().map(|_| ttl.saturating_sub(i.idle_secs)),
        paused: i.paused_by.clone().zip(i.paused_since_ms).map(|(by, since_ms)| PausedView { by, since_ms }),
        jobs: Vec::new(),
        last_command: None,
        desktop: Some(DesktopView { width: i.desktop.0, height: i.desktop.1 }),
        vnc: Some(VncView { tunnelled: i.via.is_some(), via: i.via, security: i.security }),
        web: None,
        console: None,
        tunnel: None,
        person: i.person.as_ref().map(|p| person_view_of(holder, &p.by, p.delegate.as_ref(), &p.requests, p.host_id.clone(), false, true)),
        no_shell: false,
        no_shell_shows: None,
        powershell: None,
        workspaces: Vec::new(),
        name: i.name,
        target: i.target,
    }
}

/// The rows of the web sessions.
pub fn web_rows(web: &WebManager, agents: &Agents) -> Vec<SessionRow> {
    web_rows_with(web, |c| holder_view(agents, c))
}

/// [`web_rows`] with the holder's view from `holder`.
pub fn web_rows_with(web: &WebManager, holder: impl Fn(&ConversationId) -> HolderView) -> Vec<SessionRow> {
    let ttl = web.settings().lease_ttl.as_secs();
    // The list first: a session that ends meanwhile is among the lost before it leaves the list, so it is never in neither.
    let mut list = web.list();
    let gone: Vec<WebSessionInfo> = web.lost().into_iter().filter(|g| !list.iter().any(|i| i.name == g.name)).collect();
    list.extend(gone);
    list.into_iter().map(|i| web_row(web, i, ttl, &holder)).collect()
}

/// Who asks with a page's own dialog when it is not the page in view: without it the window names the site in view. A dialog
/// without a usable address (a new tab that has loaded nothing yet) is nobody's known site, so it is not that one either.
fn asked_by_another(tab_in_view: bool, url: &str, in_view: &str) -> Option<String> {
    let o = partnerit_web::origin_of(url).unwrap_or_else(|| "about:".into());
    (!tab_in_view || o != in_view).then_some(o)
}

fn web_row(web: &WebManager, i: WebSessionInfo, ttl: u64, holder: &impl Fn(&ConversationId) -> HolderView) -> SessionRow {
    let session = web.session(&i.name);
    let said = |text: &str, max: usize| page_text(text, max, |t| session.as_ref().map_or_else(|| t.to_string(), |s| s.web().without_secrets(t)));
    let (tabs, dialog) = match &session {
        Some(s) => {
            let current = s.current_tab();
            let tabs = s
                .web()
                .tabs()
                .into_iter()
                .map(|t| WebTabView {
                    current: t.tab == current,
                    tab: t.tab,
                    url: said(&partnerit_web::origin_and_path(&t.url), TAB_TEXT_CHARS),
                    title: said(&t.title, TAB_TEXT_CHARS),
                })
                .collect();
            let dialog = crate::web_view::open_dialog(s).map(|(tab, d)| WebDialogView {
                number: d.number,
                origin: asked_by_another(tab == current, &d.url, &i.origin).map(|o| said(&o, REMOTE_TEXT_CHARS)),
                kind: d.kind,
                message: said(&d.message, REMOTE_TEXT_CHARS),
                default_prompt: said(&d.default_prompt, REMOTE_TEXT_CHARS),
            });
            (listed_tabs(tabs), dialog)
        }
        None => (Vec::new(), None),
    };
    let certificate_refused = session.as_ref().and_then(|s| s.certificate_notice()).map(|n| WebCertificateView {
        origin: said(&n.origin, REMOTE_TEXT_CHARS),
        url: said(&n.url, REMOTE_TEXT_CHARS),
        error: n.error,
        reason: n.reason,
    });
    let origin = said(&i.origin, REMOTE_TEXT_CHARS);
    let host = origin.split_once("://").map(|(_, h)| h).unwrap_or(&origin).to_string();
    SessionRow {
        kind: "web",
        host,
        systems: Vec::new(),
        system_assigned: false,
        account: String::new(),
        phase: if i.state == "ENDED" { "closed" } else { "ready" },
        state: i.state,
        holder: i.holder.as_ref().map(holder),
        lease_left_secs: i.holder.as_ref().map(|_| ttl.saturating_sub(i.idle_secs)),
        paused: i.paused_by.clone().zip(i.paused_since_ms).map(|(by, since_ms)| PausedView { by, since_ms }),
        jobs: Vec::new(),
        last_command: None,
        desktop: Some(DesktopView { width: i.view.0.min(u32::from(u16::MAX)) as u16, height: i.view.1.min(u32::from(u16::MAX)) as u16 }),
        vnc: None,
        person: i.person.as_ref().map(|p| person_view_of(holder, &p.by, p.delegate.as_ref(), &p.requests, p.host_id.clone(), false, p.loaded)),
        no_shell: false,
        no_shell_shows: None,
        powershell: None,
        web: Some(WebPageView {
            tunnel_state: i.tunnel.as_ref().map(tunnel_state),
            origin: origin.clone(),
            url: said(&i.url, REMOTE_TEXT_CHARS),
            title: said(&i.title, REMOTE_TEXT_CHARS),
            purpose: crate::handover::cut(&i.purpose, REMOTE_TEXT_CHARS),
            tabs,
            dialog,
            certificate_refused,
            placement: i.placement,
            via: i.tunnel.as_ref().filter(|t| t.kind == "ssh").map(|t| t.via.clone()),
            via_remote: i.tunnel.as_ref().filter(|t| t.kind == "ssh").map(|t| t.remote.clone()),
            kubernetes: i.tunnel.as_ref().filter(|t| t.kind == "kubernetes").map(|t| t.via.clone()),
            kubernetes_forward: i.tunnel.as_ref().filter(|t| t.kind == "kubernetes").map(|t| t.remote.clone()),
            aws_ssm: i.tunnel.as_ref().filter(|t| t.kind == "aws_ssm").map(|t| t.via.clone()),
            aws_ssm_forward: i.tunnel.as_ref().filter(|t| t.kind == "aws_ssm").map(|t| t.remote.clone()),
            gcp_iap: i.tunnel.as_ref().filter(|t| t.kind == "gcp_iap").map(|t| t.via.clone()),
            gcp_iap_forward: i.tunnel.as_ref().filter(|t| t.kind == "gcp_iap").map(|t| t.remote.clone()),
            azure_bastion: i.tunnel.as_ref().filter(|t| t.kind == "azure_bastion").map(|t| t.via.clone()),
            azure_bastion_forward: i.tunnel.filter(|t| t.kind == "azure_bastion").map(|t| t.remote),
        }),
        console: None,
        tunnel: None,
        workspaces: Vec::new(),
        name: i.name,
        target: origin,
    }
}

/// The rows of the SSH tunnels (`SshManager::forwards()`: those of tunnelled VNC and web sessions). `opening` tells whether a
/// web session of a name is still being opened ([`WebManager::is_opening`]).
pub fn tunnel_rows(ssh: &SshManager, opening: impl Fn(&str) -> bool) -> Vec<SessionRow> {
    ssh.forwards().into_iter().map(|f| tunnel_row(f, &opening)).collect()
}

fn tunnel_row(f: ForwardInfo, opening: impl Fn(&str) -> bool) -> SessionRow {
    let (account, host) = target_parts(&f.target);
    let (account, host) = (account.to_string(), host.to_string());
    SessionRow {
        kind: "tunnel",
        host,
        systems: Vec::new(),
        system_assigned: false,
        account,
        phase: "ready",
        state: "OPEN",
        holder: None,
        lease_left_secs: None,
        paused: None,
        jobs: Vec::new(),
        last_command: None,
        desktop: None,
        vnc: None,
        web: None,
        console: None,
        tunnel: Some(TunnelView { kind: "ssh", local: f.local, remote: f.remote, session_opening: opening(&f.name) }),
        person: None,
        no_shell: false,
        no_shell_shows: None,
        powershell: None,
        workspaces: Vec::new(),
        name: f.name,
        target: f.target,
    }
}

/// What a forward of the core's own reaches, as a person calls it: the last part of its remote end with the port
/// (`grafana:3000` of `shop/service/grafana:3000`, `grafana-1:3000` of `<zone>/grafana-1:3000`, the internal host of
/// `<instance>/<host>:443`). The binding it goes through (a subscription's id, a profile) names no machine.
fn forward_target(remote: &str) -> String {
    remote.rsplit('/').next().unwrap_or(remote).to_string()
}

/// The rows of the core's `kubectl port-forward`s (job-kps7), Session Manager port forwards (job-m9st) and IAP TCP
/// forwards (job-3ie8) and Azure Bastion tunnels (job-jh8v) of web sessions:
/// one per tunnelled session, named after it, as an SSH forward's row is; also of a session whose forward is still being
/// opened (job-r56o). `host` is what the forward reaches ([`forward_target`]), `target` the context, the AWS profile, the
/// Google Cloud project or the Azure subscription, `account` is empty. (The SSH forwards of web sessions come from the SSH
/// layer, `tunnel_rows`.)
pub fn kube_tunnel_rows(web: &WebManager) -> Vec<SessionRow> {
    // Before the list: a session that is listed meanwhile leaves the openings after that, so it is never in neither.
    let opening = web.opening_tunnels();
    let open: Vec<(String, TunnelInfo)> = web
        .list()
        .into_iter()
        .filter(|i| i.state != "ENDED")
        .filter_map(|i| i.tunnel.filter(|t| matches!(t.kind, "kubernetes" | "aws_ssm" | "gcp_iap" | "azure_bastion")).map(|t| (i.name, t)))
        .collect();
    let opening: Vec<(String, TunnelInfo)> = opening.into_iter().filter(|o| !open.iter().any(|(n, _)| *n == o.name)).map(|o| (o.name, o.tunnel)).collect();
    let row = |phase, state| {
        move |(name, t): (String, TunnelInfo)| SessionRow {
            kind: "tunnel",
            host: forward_target(&t.remote),
            systems: Vec::new(),
            system_assigned: false,
            account: String::new(),
            phase,
            state,
            holder: None,
            lease_left_secs: None,
            paused: None,
            jobs: Vec::new(),
            last_command: None,
            desktop: None,
            vnc: None,
            web: None,
            console: None,
            tunnel: Some(TunnelView { kind: t.kind, local: t.local, remote: t.remote, session_opening: state == "CONNECTING" }),
            person: None,
            no_shell: false,
            no_shell_shows: None,
            powershell: None,
            workspaces: Vec::new(),
            name,
            target: t.via,
        }
    };
    open.into_iter().map(row("ready", "OPEN")).chain(opening.into_iter().map(row("connecting", "CONNECTING"))).collect()
}

/// How a device's console is reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsoleView {
    /// `telnet` or `serial`.
    pub interface: &'static str,
    /// The device file a serial port's name led to when it was opened.
    pub device: Option<String>,
    /// The line settings of a serial port, as `9600 8N1`.
    pub line: Option<String>,
    /// False for Telnet: everything typed travels readable over the network.
    pub encrypted: bool,
}

/// The rows of the devices' consoles. `target` is `host:port` or the serial port's name.
pub fn console_rows(consoles: &ConsoleManager, agents: &Agents) -> Vec<SessionRow> {
    console_rows_with(consoles, |c| holder_view(agents, c))
}

pub fn console_rows_with(consoles: &ConsoleManager, holder: impl Fn(&ConversationId) -> HolderView) -> Vec<SessionRow> {
    let ttl = consoles.settings().lease_ttl.as_secs();
    consoles.list().into_iter().map(|i| console_row(i, ttl, &holder)).collect()
}

fn console_row(i: partnerit_console::SessionInfo, ttl: u64, holder: &impl Fn(&ConversationId) -> HolderView) -> SessionRow {
    SessionRow {
        kind: "console",
        host: if i.interface == "serial" { i.target.rsplit(['/', '\\']).next().unwrap_or(&i.target).to_string() } else { target_host_part(&i.target) },
        systems: Vec::new(),
        system_assigned: false,
        account: i.account.unwrap_or_default(),
        phase: if i.state == "ENDED" { "closed" } else { "ready" },
        state: i.state,
        lease_left_secs: i.holder.as_ref().map(|_| ttl.saturating_sub(i.idle_secs)),
        holder: i.holder.as_ref().map(holder),
        paused: i.paused_by.zip(i.paused_since_ms).map(|(by, since_ms)| PausedView { by, since_ms }),
        jobs: Vec::new(),
        last_command: None,
        desktop: None,
        vnc: None,
        web: None,
        console: Some(ConsoleView { interface: i.interface, device: i.device, line: i.line, encrypted: i.encrypted }),
        tunnel: None,
        person: i.person.as_ref().map(|p| person_view_of(holder, &p.by, p.delegate.as_ref(), &p.requests, p.host_id.clone(), false, true)),
        no_shell: false,
        no_shell_shows: None,
        powershell: None,
        workspaces: Vec::new(),
        name: i.name,
        target: i.target,
    }
}

/// Every row of every kind: SSH, RDP, VNC, web, consoles, then the tunnels.
pub fn rows_of(r: &Running) -> Vec<SessionRow> {
    all_rows(&r.ssh, &r.rdp.mgr, &r.vnc.mgr, &r.web.mgr, &r.console.mgr, &r.agents, r.systems.as_deref())
}

/// [`rows_of`] from its layers. [`watch`] holds them one by one and sends the same list.
fn all_rows(ssh: &SshManager, rdp: &RdpManager, vnc: &VncManager, web: &WebManager, console: &ConsoleManager, agents: &Agents, systems: Option<&Registry>) -> Vec<SessionRow> {
    let mut rows = rows(ssh, agents, systems);
    rows.extend(rdp_rows(rdp, agents));
    rows.extend(vnc_rows(vnc, agents));
    rows.extend(web_rows(web, agents));
    rows.extend(console_rows(console, agents));
    rows.extend(tunnel_rows(ssh, |n| web.is_opening(n)));
    rows.extend(kube_tunnel_rows(web));
    if let Some(registry) = systems {
        // The record the person opened the session from may have been merged into another one since. Also on an agent's word:
        // this says only which host has the session open (`sessions_to`), and nothing is recorded or allowed by it.
        for id in rows.iter_mut().filter_map(|r| r.person.as_mut()?.host_id.as_mut()) {
            *id = registry.current_id(id);
        }
        fill_workspaces_by_address(&mut rows, registry);
    }
    rows
}

/// The host part of the target of a session: `user@host:port`, `host:port` or an origin `https://host:port/`, without the
/// user, the port and the brackets of an IPv6 address.
pub(crate) fn target_host_part(target: &str) -> String {
    let rest = target.split_once("://").map_or(target, |(_, r)| r);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let rest = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => rest.rsplit_once(':').filter(|(h, p)| !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit())).map_or(rest, |(h, _)| h),
    };
    host.to_lowercase()
}

/// Gives the RDP, VNC and web rows the workspaces of the registry host with the address they connect to. These sessions have
/// no host evidence, so the address is all there is; a row whose address the registry does not hold keeps none.
fn fill_workspaces_by_address(rows: &mut [SessionRow], registry: &Registry) {
    let wanted: Vec<usize> = rows.iter().enumerate().filter(|(_, r)| (matches!(r.kind, "rdp" | "vnc" | "web") || r.console.as_ref().is_some_and(|c| c.interface == "telnet")) && r.workspaces.is_empty()).map(|(i, _)| i).collect();
    if wanted.is_empty() {
        return;
    }
    let places = Places::of(registry);
    let hosts = registry.hosts();
    for i in wanted {
        let host = target_host_part(&rows[i].target);
        let mut ids: Vec<String> = Vec::new();
        for h in hosts.iter().filter(|h| h.known_addresses().any(|a| target_host_part(&a.address) == host)) {
            for w in places.host(&h.id) {
                if !ids.contains(&w) {
                    ids.push(w);
                }
            }
        }
        rows[i].workspaces = places.refs(&ids);
    }
}

pub fn emit(ui: &Arc<dyn UiPort>, rows: Vec<SessionRow>) {
    ui::emit(&**ui, EVENT, rows);
}

/// Called after a change of the web sessions was seen: waits `quiet`, then marks every change that came meanwhile as
/// seen, so a burst of them is one emission and the delay of one is at most `quiet`.
pub async fn settle_web(changes: &mut tokio::sync::watch::Receiver<u64>, quiet: Duration) {
    tokio::time::sleep(quiet).await;
    changes.borrow_and_update();
}

/// The addresses of a web session's tabs: the session, the current tab, and each tab with its whole address.
type WebAddresses = Vec<(String, Option<String>, Vec<(String, String)>)>;

/// [`WebAddresses`] of every web session. They only say that something changed and leave the core in no row (a row has the
/// origin and the path); the window reads them with `web_tabs` when the rows arrive.
fn web_addresses(web: &WebManager) -> WebAddresses {
    web.list()
        .into_iter()
        .filter_map(|i| {
            let (current, tabs) = web.user_tabs(&i.name)?;
            Some((i.name, current, tabs.into_iter().map(|t| (t.tab, t.url)).collect()))
        })
        .collect()
}

/// What [`watch`] sent last.
#[derive(Default)]
struct LastRows {
    rows: Option<Vec<SessionRow>>,
    addresses: WebAddresses,
}

impl LastRows {
    /// Whether `now` has to be sent; it is the last then. The countdown of a lease is no change; a page's address is one also
    /// where the row does not show it (the query, the fragment, a tab above the row's limit).
    fn differ(&mut self, now: &[SessionRow], addresses: WebAddresses) -> bool {
        let mut rows = now.to_vec();
        for r in &mut rows {
            r.lease_left_secs = None;
        }
        if self.rows.as_ref() == Some(&rows) && self.addresses == addresses {
            return false;
        }
        (self.rows, self.addresses) = (Some(rows), addresses);
        true
    }
}

/// Sends the `sessions` event whenever the list changes (the countdown of a lease is not a change). Holds weak
/// handles, so it never keeps the services alive.
// Each argument is a different layer of the services; a parameter struct would only move the list (job-g26).
#[allow(clippy::too_many_arguments)]
pub fn watch(ui: Arc<dyn UiPort>, host: &partnerit_mcp::Host, ssh: &Arc<SshManager>, rdp: &Arc<RdpLayer>, vnc: &Arc<VncLayer>, web: &Arc<WebLayer>, console: &Arc<ConsoleManager>, agents: &Arc<Agents>, systems: Option<&Arc<Registry>>) -> tokio::task::JoinHandle<()> {
    let mut events = host.subscribe();
    // The web manager counts every change of its sessions; the page behind it opens and switches tabs by itself.
    let mut web_changes = web.mgr.subscribe();
    let mut web_open = true;
    // The same for the PowerShell commands of the RDP sessions.
    let mut ps_changes = rdp.mgr.powershell_changes();
    let mut ps_open = true;
    let mut ps_seen = std::collections::HashMap::new();
    let (ssh, agents, systems): (Weak<SshManager>, Weak<Agents>, Option<Weak<Registry>>) =
        (Arc::downgrade(ssh), Arc::downgrade(agents), systems.map(Arc::downgrade));
    let rdp: Weak<RdpLayer> = Arc::downgrade(rdp);
    let vnc: Weak<VncLayer> = Arc::downgrade(vnc);
    let web: Weak<WebLayer> = Arc::downgrade(web);
    let console = Arc::downgrade(console);
    crate::rt::spawn(async move {
        let mut last = LastRows::default();
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                e = events.recv() => {
                    if matches!(e, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                        return;
                    }
                }
                // Not cancelled half way: the wait of the debounce runs after the `select!` has chosen.
                c = web_changes.changed(), if web_open => {
                    if c.is_ok() {
                        settle_web(&mut web_changes, WEB_DEBOUNCE).await;
                    } else {
                        // The web manager is gone; the tick still follows the rest.
                        web_open = false;
                    }
                }
                c = ps_changes.changed(), if ps_open => {
                    if c.is_ok() {
                        settle_web(&mut ps_changes, WEB_DEBOUNCE).await;
                    } else {
                        ps_open = false;
                    }
                }
            }
            let (Some(ssh), Some(rdp), Some(vnc), Some(web), Some(console), Some(agents)) = (ssh.upgrade(), rdp.upgrade(), vnc.upgrade(), web.upgrade(), console.upgrade(), agents.upgrade()) else { return };
            crate::rdp_powershell::emit_changes(&ui, &rdp.mgr, &mut ps_seen);
            let systems = systems.as_ref().and_then(Weak::upgrade);
            let now = all_rows(&ssh, &rdp.mgr, &vnc.mgr, &web.mgr, &console, &agents, systems.as_deref());
            if last.differ(&now, web_addresses(&web.mgr)) {
                emit(&ui, now);
            }
        }
    })
}

// ---- commands of the page

fn failed(f: Fail) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": f.kind, "detail": f.message }))
}

/// The sessions (the page reads them once, then follows `sessions`).
pub fn sessions_list(services: &Arc<Services>) -> Vec<SessionRow> {
    services.running().map(|r| rows_of(&r)).unwrap_or_default()
}

/// The user takes the keyboard: the agents may not send anything to the session until it is handed back.
pub fn session_pause(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    r.ssh.pause(&name, &services.user_label()).map_err(failed)?;
    emit(services.ui(), rows_of(&r));
    Ok(())
}

/// The user hands the session back to the agents.
pub fn session_resume(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    r.ssh.resume(&name, &services.user_label()).map_err(failed)?;
    emit(services.ui(), rows_of(&r));
    Ok(())
}

/// The user gives the session to one of the window's agents (`conversation` of the `agents` list), also when another one holds
/// it: the click is the consent the original's `takeover` asks for. The other conversation's next call is refused with "lost
/// the session". Returns the short id of the previous holder. A person session is refused (`takeover_refused`): it goes to an
/// agent only as the answer to that agent's request.
pub fn session_takeover(services: &Arc<Services>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    let r = services.require()?;
    if !r.ssh.list().iter().any(|i| i.name == name) {
        return Err(ApiError::with("session_failed", json!({ "kind": "no_session", "detail": format!("There is no SSH session '{name}'.") })));
    }
    let who = r
        .agents
        .conversation_id(&conversation)
        .ok_or_else(|| ApiError::with("session_failed", json!({ "kind": "unknown_conversation", "detail": "The conversation is not an agent of this window." })))?;
    let previous = r
        .ssh
        .takeover(&name, &who, partnerit_lease::Consent::Granted)
        .map_err(|e| ApiError::with("session_failed", json!({ "kind": "takeover_refused", "detail": format!("{e:?}") })))?;
    emit(services.ui(), rows_of(&r));
    Ok(previous.map(|p| p.id8().to_string()))
}

/// The user closes the session, whoever holds it. The page asks for confirmation first.
pub async fn session_disconnect(services: &Arc<Services>, manager: &Manager, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    let address = r.ssh.list().into_iter().find(|i| i.name == name).map(|i| i.terminal);
    r.ssh.disconnect_by_user(&name, &services.user_label()).await.map_err(failed)?;
    // The view of the session, if the page had one open, goes with it (the terminal itself ended with the session).
    if let (Some(address), Ok(core)) = (address, manager.core_now()) {
        core.remove(&address);
    }
    emit(services.ui(), rows_of(&r));
    Ok(())
}

/// The person takes back a session they handed to an agent (design job-w646.1, 7.6). `kind` is `ssh`, `rdp`, `vnc` or
/// `web`. The agent's next call is refused and says so.
pub fn session_take_back(services: &Arc<Services>, kind: String, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    // Through the hand-over's families (SSH, RDP, VNC, web), which record `session_taken_back`.
    let Some(taken) = r.handover.take_back(&kind, &name, &services.user_label()) else {
        return Err(ApiError::with("session_failed", json!({ "kind": "unsupported", "detail": format!("Taking back a {kind} session is not supported yet.") })));
    };
    taken.map_err(|e| {
        let kind = match e {
            partnerit_lease::CustodyError::NoHold => "no_session",
            partnerit_lease::CustodyError::NotDelegated => "not_delegated",
            _ => "custody",
        };
        ApiError::with("session_failed", json!({ "kind": kind, "detail": e.to_string() }))
    })?;
    emit(services.ui(), rows_of(&r));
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
pub fn session_view(services: &Arc<Services>, manager: &Manager, name: String) -> Result<Opened, ApiError> {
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
        core.insert(info.terminal.clone(), Arc::new(Term::session_view(attached, info.id, &r.ssh)));
    }
    // A person session's size follows its tab (job-w646.3), so the terminal's own size, not the SSH layer's setting.
    let settings = r.ssh.settings();
    let (cols, rows) = r.ssh.terminal_size(&name).unwrap_or((settings.cols, settings.rows));
    Ok(Opened { terminal: info.terminal, cols, rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dialog_of_another_tab_is_never_the_page_in_view() {
        let page = "https://panel.example.test";
        assert_eq!(asked_by_another(true, "https://panel.example.test/a?b", page), None);
        assert_eq!(asked_by_another(false, "https://panel.example.test/a", page).as_deref(), Some(page));
        assert_eq!(asked_by_another(true, "https://evil.example.test/", page).as_deref(), Some("https://evil.example.test"));
        for (own, url) in [(false, ""), (true, ""), (false, "about:blank")] {
            assert_eq!(asked_by_another(own, url, page).as_deref(), Some("about:"), "{own} {url:?}");
        }
    }

    #[test]
    fn a_forward_is_called_after_what_it_reaches() {
        for (remote, name) in [
            ("shop/service/grafana:3000", "grafana:3000"),
            ("i-0123456789abcdef0:8080", "i-0123456789abcdef0:8080"),
            ("i-0123456789abcdef0/internal-lb.example.test:443", "internal-lb.example.test:443"),
            ("europe-west1-b/grafana-1:3000", "grafana-1:3000"),
            ("rg-net/bastion-1/rg-apps/grafana-2:3000", "grafana-2:3000"),
        ] {
            assert_eq!(forward_target(remote), name);
        }
    }

    #[tokio::test]
    async fn a_burst_of_web_changes_is_one_emission() {
        let (tx, mut rx) = tokio::sync::watch::channel(0u64);
        let mut emissions = 0;
        let burst = |n: u32| {
            for _ in 0..n {
                tx.send_modify(|v| *v += 1);
            }
        };
        burst(50);
        rx.changed().await.unwrap();
        // More changes come while the debounce waits: they are part of the same emission.
        burst(50);
        settle_web(&mut rx, WEB_DEBOUNCE).await;
        emissions += 1;
        assert!(tokio::time::timeout(Duration::from_millis(300), rx.changed()).await.is_err(), "no second emission for the same burst");
        burst(1);
        rx.changed().await.unwrap();
        settle_web(&mut rx, WEB_DEBOUNCE).await;
        emissions += 1;
        assert_eq!(emissions, 2);
    }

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
    fn a_page_s_text_is_without_what_the_person_typed_and_bounded() {
        let typed = |t: &str| t.replace("hunter-two", "[typed]");
        // The secret stands across the cut: cut first, and its first half would stay.
        let text = format!("{}hunter-two", "a".repeat(TAB_TEXT_CHARS - 5));
        let shown = page_text(&text, TAB_TEXT_CHARS, typed);
        assert!(!shown.contains("hunt") && shown.chars().count() <= TAB_TEXT_CHARS + 1, "{shown}");
        assert_eq!(page_text(&"b".repeat(2_000_000), REMOTE_TEXT_CHARS, typed).chars().count(), REMOTE_TEXT_CHARS + 1);
    }

    #[test]
    fn a_row_lists_a_bounded_number_of_tabs_and_always_the_current_one() {
        let tabs = |n: usize, current: usize| (0..n).map(|i| WebTabView { tab: format!("t{i}"), url: String::new(), title: String::new(), current: i == current }).collect::<Vec<_>>();
        assert_eq!(listed_tabs(tabs(MAX_TABS, 3)).len(), MAX_TABS);
        for (n, current) in [(MAX_TABS + 50, MAX_TABS + 20), (MAX_TABS + 50, 0), (MAX_TABS + 1, MAX_TABS)] {
            let listed = listed_tabs(tabs(n, current));
            assert_eq!((listed.len(), listed.iter().filter(|t| t.current).count()), (MAX_TABS, 1));
        }
    }

    #[test]
    fn vnc_and_tunnel_rows_carry_what_the_panel_shows() {
        let info = |via: Option<&str>| VncSessionInfo {
            name: "ai-127-0-0-1-vnc-5901".into(),
            id: 4,
            key: "vnc-4".into(),
            target: "127.0.0.1:5901".into(),
            route: "direct (loopback)".into(),
            state: "PAUSED",
            holder: None,
            idle_secs: 0,
            server_name: String::new(),
            security: "VNC authentication",
            created_ms: 0,
            paused_by: Some("alice".into()),
            paused_since_ms: Some(77),
            desktop: (1024, 768),
            via: via.map(str::to_string),
            person: None,
        };
        let holder = |c: &ConversationId| HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None };
        let row = vnc_row(info(None), 120, &holder);
        assert_eq!((row.kind, row.state, row.phase, row.host.as_str(), row.account.as_str()), ("vnc", "PAUSED", "ready", "127.0.0.1", ""));
        assert_eq!(row.paused, Some(PausedView { by: "alice".into(), since_ms: 77 }));
        assert_eq!(row.desktop, Some(DesktopView { width: 1024, height: 768 }));
        assert_eq!(row.vnc, Some(VncView { tunnelled: false, via: None, security: "VNC authentication" }));
        // A name of any length that the server gives decides neither the size of the event nor what is in it.
        let named = |name: String| vnc_row(VncSessionInfo { server_name: name, ..info(None) }, 120, &holder).host;
        assert_eq!(named("x".repeat(2_000_000)).chars().count(), REMOTE_TEXT_CHARS + 1);
        let tunnelled = vnc_row(info(Some("tester@gate.example.test:22")), 120, &holder);
        assert_eq!(tunnelled.vnc.map(|v| (v.tunnelled, v.via)), Some((true, Some("tester@gate.example.test:22".to_string()))));

        let forward = ForwardInfo {
            name: "ai-127-0-0-1-vnc-5901".into(),
            id: 9,
            target: "tester@gate.example.test:22".into(),
            local: "127.0.0.1:40001".into(),
            remote: "localhost:5901".into(),
            terminal: "t9".into(),
            created_ms: 0,
        };
        let t = tunnel_row(forward.clone(), |n| n == "ai-panel");
        assert_eq!((t.kind, t.state, t.phase, t.host.as_str(), t.account.as_str(), t.target.as_str()), ("tunnel", "OPEN", "ready", "gate.example.test", "tester", "tester@gate.example.test:22"));
        assert_eq!(t.tunnel, Some(TunnelView { kind: "ssh", local: "127.0.0.1:40001".into(), remote: "localhost:5901".into(), session_opening: false }));
        assert!(t.holder.is_none() && t.desktop.is_none() && t.vnc.is_none());
        let v = serde_json::to_value(&t).unwrap();
        assert_eq!((&v["tunnel"]["remote"], &v["tunnel"]["session_opening"]), (&json!("localhost:5901"), &json!(false)));
        // The tunnel is open, the web session it is for not yet.
        let t = tunnel_row(ForwardInfo { name: "ai-panel".into(), ..forward }, |n| n == "ai-panel");
        assert_eq!((t.state, t.tunnel.unwrap().session_opening), ("OPEN", true));
    }

    /// The window reads the tabs again when rows arrive, so a change the rows do not show has to send them (job-n6b7).
    #[test]
    fn rows_are_sent_for_an_address_that_only_the_tabs_show() {
        let rows = |left| vec![SessionRow { lease_left_secs: Some(left), ..ssh_row() }];
        let at = |url: &str| vec![("ai-panel".to_string(), Some("T1".to_string()), vec![("T1".to_string(), url.to_string())])];
        let mut last = LastRows::default();
        assert!(last.differ(&rows(100), at("https://panel.example.test/a?x=1")), "the first list");
        assert!(!last.differ(&rows(99), at("https://panel.example.test/a?x=1")), "a countdown is no change");
        assert!(last.differ(&rows(99), at("https://panel.example.test/a?x=2")));
        assert!(last.differ(&rows(99), at("https://panel.example.test/a?x=2#tab")));
        assert!(!last.differ(&rows(99), at("https://panel.example.test/a?x=2#tab")));
        assert!(last.differ(&[], vec![]));
    }

    #[test]
    fn a_row_serialises_without_output_or_secrets() {
        let row = ssh_row();
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["holder"]["cli"], "claude");
        assert_eq!(v["last_command"]["state"], "ok");
        assert!(v.get("output").is_none());
        assert_eq!(v["systems"], json!([]));
        assert!(v.get("system").is_none(), "the single `system` field is gone");
    }

    fn ssh_row() -> SessionRow {
        SessionRow {
            kind: "ssh",
            name: "ai-host".into(),
            target: "tester@127.0.0.1:2222".into(),
            host: "host".into(),
            systems: vec![],
            system_assigned: false,
            account: "tester".into(),
            phase: "ready",
            state: "READY",
            holder: Some(HolderView { kind: "agent", id: "ab12cd34".into(), cli: Some("claude"), terminal: Some("t1".into()), workspace: None }),
            lease_left_secs: Some(100),
            paused: None,
            jobs: vec![JobView { id: "job-1".into(), command: "sleep 5".into(), state: "RUNNING".into(), started_ms: 1 }],
            last_command: Some(last_view(&last("run", Some(0)), false)),
            desktop: None,
            vnc: None,
            web: None,
            console: None,
            tunnel: None,
            person: None,
            no_shell: false,
            no_shell_shows: None,
            powershell: None,
            workspaces: vec![],
        }
    }

    #[test]
    fn a_desktop_or_web_session_shows_the_workspace_of_the_host_at_its_address() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let place = registry.create_workspace("Beta", None, "alice.example").unwrap().id;
        let evidence = partnerit_systems::Evidence::new("web01.example.test", 22, Some("web01"), vec![partnerit_systems::Fingerprint::new(partnerit_systems::FingerprintKind::SshHostKey, "SHA256", "SHA256:fakeFingerprint1").unwrap()]);
        let partnerit_systems::Observation::New { host } = registry.observe(&evidence).unwrap() else { panic!("expected a new host") };
        registry.set_host_workspace(&host.id, Some(&place)).unwrap();
        let row = |kind, target: &str| SessionRow { kind, target: target.into(), ..ssh_row() };
        let mut rows = [row("rdp", "web01.example.test:3389"), row("web", "https://WEB01.example.test/"), row("vnc", "other.example.test:5901"), row("ssh", "a@web01.example.test:22")];
        fill_workspaces_by_address(&mut rows, &registry);
        let names: Vec<Vec<&str>> = rows.iter().map(|r| r.workspaces.iter().map(|w| w.name.as_str()).collect()).collect();
        assert_eq!(names, [vec!["Beta"], vec!["Beta"], vec![], vec![]], "an SSH row is filled by the key of its host, not here");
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
        let shop = registry.create_system("Shop", "shop", &[], "alice.example").unwrap();
        let billing = registry.create_system("Billing", "billing", &[], "alice.example").unwrap();
        registry.assign(&host.id, &billing.id).unwrap();
        registry.assign(&host.id, &shop.id).unwrap();
        assert_eq!(system_names(&registry, &host.id), ["Billing", "Shop"]);
        registry.unassign(&host.id, &billing.id).unwrap();
        assert_eq!(system_names(&registry, &host.id), ["Shop"]);
    }

    // ---- the host of a session: the registry's rule for a connection, not the first record with the key or the address

    mod placing {
        use super::*;
        use partnerit_systems::{Fingerprint, FingerprintKind, HostEdit, Observation};

        fn key(n: u8) -> Vec<Fingerprint> {
            vec![Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", &format!("SHA256:fakeCloneKey{n}")).unwrap()]
        }

        fn ev(host: &str, name: Option<&str>, n: u8) -> Evidence {
            Evidence::new(host, 22, name, key(n))
        }

        fn registry() -> (tempfile::TempDir, Registry) {
            let dir = tempfile::tempdir().unwrap();
            let r = Registry::open(&dir.path().join("systems")).unwrap();
            (dir, r)
        }

        /// Two machines that share a key, recorded in the given order.
        fn clones(r: &Registry, first: &Evidence, second: &Evidence) -> (partnerit_systems::Host, partnerit_systems::Host) {
            let Observation::New { host: a } = r.observe(first).unwrap() else { panic!("expected a new host") };
            let b = r.create_host(second).unwrap();
            (a, b)
        }

        fn label(r: &Registry, e: &Evidence, shell: Option<&str>, target: &str) -> (String, Vec<String>, Option<String>) {
            place_in(Some(r), Some(e), None, shell, target)
        }

        #[test]
        fn clones_with_a_shared_key_are_told_apart_in_both_orders_of_the_records() {
            let alder = ev("alder.example.test", Some("alder"), 1);
            let dev = ev("alder-dev.example.test", Some("alder-dev"), 1);
            for (first, second) in [(&alder, &dev), (&dev, &alder)] {
                let (_dir, r) = registry();
                let (a, b) = clones(&r, first, second);
                let shop = r.create_system("Shop", "shop", &[], "alice.example").unwrap();
                let lab = r.create_system("Lab", "lab", &[], "alice.example").unwrap();
                let (alder_id, dev_id) = if first.machine_name.as_deref() == Some("alder") { (&a.id, &b.id) } else { (&b.id, &a.id) };
                r.assign(alder_id, &shop.id).unwrap();
                r.assign(dev_id, &lab.id).unwrap();
                let before = r.hosts();
                let (name, systems, id) = label(&r, &alder, Some("alder"), "alder.example.test");
                assert_eq!((name.as_str(), systems, id.as_deref()), ("alder", vec!["Shop".to_string()], Some(alder_id.as_str())));
                let (name, systems, id) = label(&r, &dev, Some("alder-dev"), "alder-dev.example.test");
                assert_eq!((name.as_str(), systems, id.as_deref()), ("alder-dev", vec!["Lab".to_string()], Some(dev_id.as_str())));
                assert_eq!(r.hosts(), before, "asking records nothing");
            }
        }

        #[test]
        fn a_machine_that_reports_another_name_is_not_the_record_with_its_key() {
            let (_dir, r) = registry();
            let Observation::New { host } = r.observe(&ev("alder.example.test", Some("alder"), 1)).unwrap() else { panic!() };
            let shop = r.create_system("Shop", "shop", &[], "alice.example").unwrap();
            r.assign(&host.id, &shop.id).unwrap();
            let before = r.hosts();
            // The name difference is unanswered: nothing of the record may be claimed, the row says what the session knows.
            let (name, systems, id) = label(&r, &ev("alder-new.example.test", Some("alder-new"), 1), Some("alder-new"), "alder-new.example.test");
            assert_eq!((name.as_str(), systems, id), ("alder-new", Vec::<String>::new(), None));
            // Without a name from the shell, the address it connects to.
            let (name, systems, id) = label(&r, &ev("alder-new.example.test", Some("alder-new"), 1), None, "alder-new.example.test");
            assert_eq!((name.as_str(), systems, id), ("alder-new.example.test", Vec::<String>::new(), None));
            assert_eq!(r.hosts(), before, "nothing recorded: no address, no key");
        }

        #[test]
        fn clones_that_cannot_be_told_apart_and_a_changed_key_claim_nothing() {
            let (_dir, r) = registry();
            let (a, _) = clones(&r, &ev("alder.example.test", Some("alder"), 1), &ev("alder-dev.example.test", Some("alder-dev"), 1));
            let shop = r.create_system("Shop", "shop", &[], "alice.example").unwrap();
            r.assign(&a.id, &shop.id).unwrap();
            // The machine reported no name and was never reached at this address: it may be either record.
            let (name, systems, id) = label(&r, &ev("third.example.test", None, 1), None, "third.example.test");
            assert_eq!((name.as_str(), systems, id), ("third.example.test", Vec::<String>::new(), None));
            // The same address under the same name but another key: a reinstalled machine or another one.
            let (name, systems, id) = label(&r, &ev("alder.example.test", Some("alder"), 2), Some("alder"), "alder.example.test");
            assert_eq!((name.as_str(), systems, id), ("alder", Vec::<String>::new(), None));
            // A machine nobody knows.
            let (name, _, id) = label(&r, &ev("new.example.test", Some("newhost"), 3), Some("newhost"), "new.example.test");
            assert_eq!((name.as_str(), id), ("newhost", None));
        }

        #[test]
        fn a_clone_that_kept_the_name_is_the_record_and_both_addresses_carry_its_name() {
            // What the registry does today (crate documentation): name and key equal, another address: the same machine
            // reached at a second address. The rows differ by their `target`, which the page shows.
            let (_dir, r) = registry();
            let Observation::New { host } = r.observe(&ev("alder.example.test", Some("alder"), 1)).unwrap() else { panic!() };
            let clone = ev("10.0.0.7", Some("alder"), 1);
            let Observation::Known { address_added: true, .. } = r.observe(&clone).unwrap() else { panic!("merged by name and key") };
            assert_eq!(r.hosts().len(), 1);
            let (a, _, ia) = label(&r, &ev("alder.example.test", Some("alder"), 1), Some("alder"), "alder.example.test");
            let (b, _, ib) = label(&r, &clone, Some("alder"), "10.0.0.7");
            assert_eq!((a.as_str(), b.as_str()), ("alder", "alder"));
            assert_eq!((ia.as_deref(), ib.as_deref()), (Some(host.id.as_str()), Some(host.id.as_str())));
        }

        #[test]
        fn a_host_reached_by_two_addresses_is_one_record() {
            let (_dir, r) = registry();
            let Observation::New { host } = r.observe(&ev("web01.example.test", Some("web01"), 4)).unwrap() else { panic!() };
            // The qualified name is the same name as the short one.
            let second = ev("web01.internal.example.test", Some("web01.internal.example.test"), 4);
            assert!(matches!(r.observe(&second).unwrap(), Observation::Known { address_added: true, .. }));
            let (name, _, id) = label(&r, &second, Some("web01.internal.example.test"), "web01.internal.example.test");
            assert_eq!((name.as_str(), id.as_deref()), ("web01", Some(host.id.as_str())));
        }

        #[test]
        fn a_name_a_person_gave_wins() {
            let (_dir, r) = registry();
            let Observation::New { host } = r.observe(&ev("web01.example.test", Some("web01"), 5)).unwrap() else { panic!() };
            r.edit_host(&host.id, &HostEdit { name: Some(Some("Shop frontend".into())), ..Default::default() }, false).unwrap();
            let (name, _, id) = label(&r, &ev("web01.example.test", Some("web01"), 5), Some("web01"), "web01.example.test");
            assert_eq!((name.as_str(), id.as_deref()), ("Shop frontend", Some(host.id.as_str())));
            // A person-given name is not the machine's own: the clone under another name does not inherit it.
            let (name, _, id) = label(&r, &ev("web02.example.test", Some("web02"), 5), Some("web02"), "web02.example.test");
            assert_eq!((name.as_str(), id), ("web02", None));
        }

        #[test]
        fn a_person_session_names_the_host_the_person_chose() {
            let (_dir, r) = registry();
            let Observation::New { host } = r.observe(&ev("web01.example.test", Some("web01"), 6)).unwrap() else { panic!() };
            let (name, _, id) = place_in(Some(&r), None, Some(&host.id), None, "web01.example.test");
            assert_eq!((name.as_str(), id.as_deref()), ("web01", Some(host.id.as_str())));
            // The record was merged into another one while the session was open.
            let Observation::New { host: kept } = r.observe(&ev("shop.example.test", None, 7)).unwrap() else { panic!() };
            r.merge_hosts(&kept.id, &host.id).unwrap();
            assert_eq!(place_in(Some(&r), None, Some(&host.id), None, "web01.example.test").2.as_deref(), Some(kept.id.as_str()));
            // Merged on an agent's word alone: the row does not say that the session is on the kept host.
            let Observation::New { host: other } = r.observe(&ev("other.example.test", None, 8)).unwrap() else { panic!() };
            r.merge_claimed_hosts(&kept.id, &other.id).unwrap();
            assert_eq!(place_in(Some(&r), None, Some(&other.id), None, "other.example.test"), ("other.example.test".to_string(), Vec::new(), None));
        }
    }
}
