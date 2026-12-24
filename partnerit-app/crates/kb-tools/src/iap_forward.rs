//! IAP TCP forwarding run and supervised by the core (job-3ie8): the way a web session reaches a panel on a private
//! Compute Engine instance (no external address), as a person does with `gcloud compute start-iap-tunnel` in a terminal.
//! The web tools ask for it through the services (`partnerit-services`, `web_iap.rs`); an agent never runs
//! `gcloud compute start-iap-tunnel` in its own shell. The counterpart of [`crate::ssm_forward`] for Google Cloud, with the
//! same shape on purpose: what differs is the command, the readiness line and the classification of a failure.
//!
//! # The rules of a project are those of PartnerIT's `gcloud` commands
//!
//! - Only a project of this core that is linked to an account record of the registry is used (the `gcp` bindings of
//!   [`KnowledgeLayer::linked_profiles`], whose profile is the project id, job-ip5j). An unlinked one is refused with what
//!   to do (link it with `kb_add_cloud_account`, or ask the user); nothing runs.
//! - A project whose account is not certain (`moved`, `ambiguous`) is refused, as for a collection.
//! - A project outside the agent's workspace is asked about through the workspace gate
//!   ([`partnerit_tool_common::workspace::WorkspaceGate::records`], protocol `cloud`). The person's own session asks
//!   nobody.
//! - An expired login is a refusal with the person's command (`gcloud auth login`, [`crate::gcp::login_command`]);
//!   PartnerIT never starts it. A missing `gcloud` is `tool_missing`.
//!
//! # The process
//!
//! `gcloud compute start-iap-tunnel <instance> <port> --local-host-port=127.0.0.1:<local port> --zone <zone> --project
//! <project>`: no shell, no standard input, the core's environment without its own `PARTNERIT_*` settings plus the fixed
//! variables of PartnerIT's `gcloud` ([`partnerit_kb::gcp::GCLOUD_ENV`]: no prompt, no update check), the program's own
//! process group (Unix) or job object without a console window (Windows; `gcloud.cmd` starts `cmd` and python), as
//! [`crate::ssm_forward`] starts `aws`. The command runs with
//! the person's active configuration and its login, as PartnerIT's other `gcloud` commands do; the project and the zone
//! are always named, so neither the configuration's default project nor its zone decides.
//!
//! The local port is chosen by the core (a free port on 127.0.0.1 at the start), rather than `0` and reading gcloud's
//! choice: a restart uses the same one so the web session's route stays right. `127.0.0.1` rather than gcloud's default
//! `localhost`, which may bind the IPv6 loopback only.
//!
//! The forward is ready when gcloud prints `Listening on port [<n>].` Source of the wording: Google's "Using IAP for TCP
//! forwarding" (https://docs.cloud.google.com/iap/docs/using-tcp-forwarding, section "Tunneling other TCP connections",
//! which shows `Listening on port [LOCAL_PORT].`), and the gcloud source (`command_lib/compute/iap_tunnel.py`,
//! `log.out.Print('Listening on port [%d].' ...)`), read on 2026-12-22. gcloud prints it through its output stream, but a
//! status line could move to the other stream in a later version, so both standard output and standard error are
//! watched for it. Standard output is read to its end and never kept. Standard error is kept only to classify a failure
//! (only fixed sentences of PartnerIT reach a message, never gcloud's text: it names the account and the project) and is
//! never recorded.
//!
//! The failures IAP itself reports (`Error while connecting [<code>: '<reason>']`) are told apart by their code, from
//! Google's troubleshooting pages (https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-ssh-errors):
//! 4003 `failed to connect to backend` (no firewall rule lets IAP's range 35.235.240.0/20 reach the port, or nothing
//! listens on it) and 4033 `not authorized` (the login lacks `roles/iap.tunnelResourceAccessor`).
//!
//! The local end is a TCP port, which every local user of the core's computer could connect to while it is open: gcloud
//! offers nothing else. Said in the README.
//! Another account could also listen on it itself while the tool does not yet, or not any more: see [`crate::kube_forward`]
//! for the check (`port_taken`).
//!
//! When gcloud ends on its own (the network dropped, the instance was stopped), the core starts it again on the same
//! local port, at most [`RESTARTS`] times in [`RESTART_WINDOW`]; after that, or when the restart fails, the forward ends
//! and the web session ends with it. [`IapForward::close`] ends it with the session: a termination signal first, so
//! gcloud closes its WebSocket connections to IAP cleanly, and a kill after [`crate::ssm_forward::TERM_GRACE`], as for Session Manager
//! (on Windows everything is ended at once, [`crate::tree::end`]).
//!
//! # Audit records
//!
//! Each names the conversation (none for the person's session), the user and the account record of the project
//! (`host_id`):
//! - `iap_forward_opened` {session, project, zone, instance, port, local_port, command, by};
//! - `iap_forward_failed` {session, project, zone, instance, port, command, by, reason} (nothing was opened);
//! - `iap_forward_restarted` {session, project, local_port, reason, restarts};
//! - `iap_forward_closed` {session, project, local_port, reason, restarts}.
//!
//! `command` is the exact command line ([`crate::local::shown_command`]): a project id, a zone, an instance name and
//! ports, never a credential. `reason` is a state (`login_expired`, `tool_missing`, `iap_not_allowed`,
//! `iap_backend_unreachable`, ...) or a sentence of PartnerIT's; never the output of gcloud.

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_audit::{Context, Event};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{oneshot, watch};

use crate::aws::LinkedProfile;
use crate::collect::Refusal;
use crate::gcp::{gcp_message, gcp_trouble_of, login_command};
use crate::kube::Trouble;
use crate::kube_forward::{port_taken, ForwardBy, PORT_TAKEN_ADVICE};
use crate::layer::KnowledgeLayer;
use crate::local::{shown_command, LocalOutput, LocalProgram};
use crate::reader::{CLOUD, OUTSIDE};
use crate::tree::{self, end, Group};

pub const IAP_OPENED: &str = "iap_forward_opened";
pub const IAP_FAILED: &str = "iap_forward_failed";
pub const IAP_RESTARTED: &str = "iap_forward_restarted";
pub const IAP_CLOSED: &str = "iap_forward_closed";

/// How long gcloud may take to print `Listening on port`: its connection test to the instance included.
pub const READY_LIMIT: Duration = Duration::from_secs(30);
/// How many times a forward that ended on its own is started again within [`RESTART_WINDOW`].
pub const RESTARTS: usize = 3;
pub const RESTART_WINDOW: Duration = Duration::from_secs(120);
/// Most bytes of standard error kept for the classification of a failure.
const MAX_STDERR: usize = 16 * 1024;

/// What gcloud prints once it listens (see the module for the source).
const READY_LINE: &str = "Listening on port";

/// A forward someone asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IapRequest {
    /// The id of a linked Google Cloud project of this core.
    pub project: String,
    /// The zone of the instance (`europe-west1-b`).
    pub zone: String,
    /// The name of the Compute Engine instance.
    pub instance: String,
    /// The port on the instance.
    pub port: u16,
    /// The web session's name: the forward is shown and recorded with it.
    pub session: String,
}

impl IapRequest {
    /// `<zone>/<instance>:<port>`, as the knowledge base records the way in.
    pub fn remote(&self) -> String {
        format!("{}/{}:{}", self.zone, self.instance, self.port)
    }

    /// Nothing in the request reaches gcloud as an option. `Err` with the reason.
    pub fn check(&self) -> Result<(), String> {
        if !partnerit_kb::gcp::project_id(&self.project) {
            return Err(format!("`project` {:?} is not the id of a Google Cloud project", self.project));
        }
        if !partnerit_kb::gcp::zone_name(&self.zone) {
            return Err(format!("`zone` {:?} is not a Compute Engine zone (for example europe-west1-b)", self.zone));
        }
        if !partnerit_kb::valid_gcp_instance_name(&self.instance) {
            return Err(format!("`instance` {:?} is not the name of a Compute Engine instance (lower-case letters, digits and dashes, starting with a letter)", self.instance));
        }
        if self.port == 0 {
            return Err("`port` 0 is not a port to forward to".into());
        }
        Ok(())
    }
}

/// What every record of one forward names.
#[derive(Clone)]
struct Recorder {
    layer: Arc<KnowledgeLayer>,
    ctx: Context,
    session: String,
    project: String,
}

impl Recorder {
    fn record(&self, kind: &str, mut data: Value) {
        data["session"] = json!(self.session);
        data["project"] = json!(self.project);
        let _ = self.layer.audit.append(&self.ctx, Event::Unknown { kind: kind.into(), data });
    }
}

/// One IAP TCP forward the core runs.
#[derive(Clone)]
pub struct IapForward(Arc<Shared>, #[allow(dead_code)] Arc<crate::local::CloseOnDrop>);

struct Shared {
    local_port: u16,
    project: String,
    record: String,
    remote: String,
    ended: watch::Sender<Option<String>>,
    close: watch::Sender<Option<String>>,
}

impl IapForward {
    /// The TCP port on 127.0.0.1 the forward listens on.
    pub fn local_port(&self) -> u16 {
        self.0.local_port
    }
    /// The project it runs in.
    pub fn project(&self) -> &str {
        &self.0.project
    }
    /// The account record the project is linked to.
    pub fn record(&self) -> &str {
        &self.0.record
    }
    /// `<zone>/<instance>:<port>`.
    pub fn remote(&self) -> &str {
        &self.0.remote
    }
    /// Why it ended, once it has.
    pub fn ended(&self) -> Option<String> {
        self.0.ended.borrow().clone()
    }
    /// Waits for the end and returns its reason.
    pub async fn wait_ended(&self) -> String {
        let mut rx = self.0.ended.subscribe();
        loop {
            if let Some(r) = rx.borrow_and_update().clone() {
                return r;
            }
            if rx.changed().await.is_err() {
                return "the forward ended".into();
            }
        }
    }
    /// Ends it (safe to call twice: the first reason is recorded) and waits until gcloud has ended.
    pub async fn close(&self, reason: &str) {
        self.0.close.send_if_modified(|r| {
            if r.is_none() {
                *r = Some(reason.to_string());
                true
            } else {
                false
            }
        });
        let _ = tokio::time::timeout(Duration::from_secs(10), self.wait_ended()).await;
    }
}

/// A started gcloud.
struct Running {
    child: tokio::process::Child,
    group: Group,
    stderr: Arc<Mutex<String>>,
}

/// Why a start failed: the refusal's code, the state for the record, and a sentence for the agent and the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartFailure {
    pub code: &'static str,
    pub reason: String,
    pub message: String,
}

/// The fixed sentence of a refused IAP permission.
fn not_allowed(req: &IapRequest) -> String {
    format!(
        "the login of the project {} may not open an IAP tunnel to the instance {}: it needs the role IAP-secured Tunnel User (roles/iap.tunnelResourceAccessor) on the project or the instance, and leave to read the instance (compute.instances.get); a project administrator grants it",
        req.project, req.instance
    )
}

/// What the output of a start says about its failure. `first`: nothing of this forward has run yet, so a gcloud still
/// silent at its time limit waits for a person. `login`: how the project's CLI is logged in (`user`,
/// `service_principal`). Only fixed sentences are kept (see the module).
pub fn classify(out: &LocalOutput, first: bool, req: &IapRequest, login: Option<&str>) -> StartFailure {
    let err = &out.stderr;
    let f = |code: &'static str, reason: &str, message: String| StartFailure { code, reason: reason.into(), message };
    // IAP's own codes first: their text says "not authorized" and would otherwise read as a login or a permission of
    // another kind (see the module for the source).
    if err.contains("[4003") || err.contains("failed to connect to backend") || err.contains("Failed to connect to port") {
        return f(
            "forward_failed",
            "iap_backend_unreachable",
            format!(
                "IAP could not reach port {} of the instance {}: a firewall rule of the instance's network must allow ingress from 35.235.240.0/20 (the range IAP uses for TCP forwarding) to that port, and something must listen on it",
                req.port, req.instance
            ),
        );
    }
    if err.contains("[4033") || err.contains("'not authorized'") || err.contains("Handshake status 40") {
        return f("forward_failed", "iap_not_allowed", not_allowed(req));
    }
    let command = login_command(login);
    match gcp_trouble_of(out, first) {
        None => f("forward_failed", "ended", "gcloud compute start-iap-tunnel ended without forwarding a port".into()),
        Some(Trouble::ToolMissing) => f("tool_missing", "tool_missing", gcp_message(&Trouble::ToolMissing, &req.project, command.as_deref())),
        Some(t @ Trouble::LoginExpired) => f("login_expired", "login_expired", gcp_message(&t, &req.project, command.as_deref())),
        Some(Trouble::NotReadable) => f("forward_failed", "iap_not_allowed", not_allowed(req)),
        Some(Trouble::NotFound) => f("forward_failed", "not_found", format!("Google Cloud does not know the instance {} in the zone {} of the project {}", req.instance, req.zone, req.project)),
        Some(t) => f("forward_failed", t.state(), gcp_message(&t, &req.project, command.as_deref())),
    }
}

/// A free TCP port on 127.0.0.1 now.
fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

impl KnowledgeLayer {
    /// Opens an IAP TCP forward for a web session (see the module). `Err` when nothing runs: the refusal's code is
    /// `usage`, `unavailable`, `unknown_project`, `not_linked`, `project_unusable`, `outside_workspace`, `login_expired`,
    /// `tool_missing` or `forward_failed`, and its message is for the agent (or the person).
    pub async fn open_iap_forward(self: &Arc<Self>, by: ForwardBy<'_>, req: &IapRequest) -> Result<IapForward, Refusal> {
        req.check().map_err(|why| Refusal::new("usage", format!("{why}. Nothing was opened.")))?;
        let Some(setup) = self.gcp_setup().cloned() else {
            return Err(Refusal::new("unavailable", "This core has no access to the Google Cloud CLI's configurations, so no IAP forward can be opened. Nothing was opened. Tell the user."));
        };
        // A configuration that changed since the last discovery is read first, so a project the person just added is known.
        if self.gcp_files_changed() {
            self.discover_profiles(crate::kube::Asker::Core).await;
        }
        let linked = self.iap_project(req)?;
        if let ForwardBy::Agent(who) = by {
            if let Some(gate) = self.gate.get() {
                gate.records(who, CLOUD, std::slice::from_ref(&linked.record)).await.map_err(|r| Refusal::new(OUTSIDE, r.message))?;
            }
        }
        let record = self.registry().host(&linked.record);
        let ctx = Context {
            user_id: self.user_id(),
            conversation: match by {
                ForwardBy::Agent(who) => Some(who.clone()),
                ForwardBy::Person => None,
            },
            system_id: record.as_ref().and_then(|r| if let [only] = r.systems.as_slice() { Some(only.clone()) } else { None }),
            host_id: Some(linked.record.clone()),
            session_key: None,
        };
        let rec = Recorder { layer: self.clone(), ctx, session: req.session.clone(), project: req.project.clone() };
        let local_port = free_port().map_err(|e| Refusal::new("forward_failed", format!("No free local port for the forward: {}. Nothing was opened. Tell the user.", e.kind())))?;
        let args = vec![
            "compute".to_string(),
            "start-iap-tunnel".into(),
            req.instance.clone(),
            req.port.to_string(),
            format!("--local-host-port=127.0.0.1:{local_port}"),
            "--zone".into(),
            req.zone.clone(),
            "--project".into(),
            req.project.clone(),
        ];
        // The shown name is `gcloud` also on Windows, where the program is `gcloud.cmd`, as the other gcloud records show it.
        let command = shown_command("gcloud", &args);
        let data = || json!({"zone": req.zone, "instance": req.instance, "port": req.port, "command": command, "by": by.name()});
        let login = linked.login.clone();
        let running = match start(&setup.program, &args, local_port, req, login.as_deref(), true).await {
            Ok(r) => r,
            Err(f) => {
                let mut d = data();
                d["reason"] = json!(f.reason);
                rec.record(IAP_FAILED, d);
                let advice = match f.code {
                    "login_expired" => " Ask the user to log in; do not run gcloud auth login or any other login yourself.",
                    "tool_missing" => " Tell the user.",
                    _ => match f.reason.as_str() {
                        "iap_not_allowed" | "iap_backend_unreachable" => " Tell the user; do not change IAM or firewall rules and do not start gcloud compute start-iap-tunnel yourself.",
                        "port_taken" => PORT_TAKEN_ADVICE,
                        "needs_person" | "unreachable" => " Ask the user; do not start gcloud compute start-iap-tunnel yourself.",
                        _ => " Check the project, the zone, the instance and the port, or ask the user. Do not start gcloud compute start-iap-tunnel yourself.",
                    },
                };
                return Err(Refusal::new(f.code, format!("gcloud compute start-iap-tunnel to {} in the project {} did not start: {}. Nothing was opened.{advice}", req.remote(), req.project, f.message)));
            }
        };
        let mut d = data();
        d["local_port"] = json!(local_port);
        rec.record(IAP_OPENED, d);
        let (ended, _) = watch::channel(None);
        let (close, close_rx) = watch::channel(None);
        let shared = Arc::new(Shared { local_port, project: req.project.clone(), record: linked.record.clone(), remote: req.remote(), ended, close });
        tokio::spawn(supervise(shared.clone(), running, setup.program.clone(), args, req.clone(), login, close_rx, rec));
        Ok(IapForward(shared.clone(), Arc::new(crate::local::CloseOnDrop(shared.close.clone()))))
    }

    /// The linked binding of the project a request names (see the module).
    fn iap_project(&self, req: &IapRequest) -> Result<LinkedProfile, Refusal> {
        let name = crate::targets::name(&req.project);
        // Only `gcp` bindings: an AWS profile or an Azure subscription could carry the same text.
        let linked: Vec<LinkedProfile> = self.linked_profiles().into_iter().filter(|l| l.provider == "gcp" && l.profile == req.project).collect();
        let Some(l) = linked.iter().find(|l| l.state.as_deref() == Some("ok")).or(linked.first()).cloned() else {
            let known = self.profiles().profiles.iter().any(|p| p.provider == "gcp" && p.profile == req.project);
            return Err(if known {
                Refusal::new("not_linked", format!("The Google Cloud project {name} is not linked to an account of PartnerIT's registry, so the core does not forward into it. Nothing was opened. Link it with kb_add_cloud_account (provider gcp) when your work needs that project, or ask the user."))
            } else {
                Refusal::new("unknown_project", format!("No configuration of the Google Cloud CLI on this core names the project {name}. Nothing was opened. kb_targets lists the Google Cloud projects of this core and the accounts they reach; ask the user when the project you need is not there. Do not create a configuration."))
            });
        };
        if matches!(l.state.as_deref(), Some("moved" | "ambiguous")) {
            return Err(Refusal::new("project_unusable", format!("The Google Cloud project {name} now reaches another account record than the one it is linked to, or its account is not certain. Nothing was opened. Do not use this project; ask the user.")));
        }
        Ok(l)
    }
}

/// Starts gcloud and waits for its `Listening on port`.
async fn start(program: &LocalProgram, args: &[String], local_port: u16, req: &IapRequest, login: Option<&str>, first: bool) -> Result<Running, StartFailure> {
    let mut cmd = tokio::process::Command::new(&program.program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    for (k, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("PARTNERIT_")) {
        cmd.env_remove(k);
    }
    cmd.envs(program.env.iter().map(|(k, v)| (k, v)));
    if let Some(d) = program.directory.as_ref().filter(|d| d.is_dir()) {
        cmd.current_dir(d);
    }
    let command = login_command(login);
    let (mut child, mut group) = tree::spawn(&mut cmd).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => StartFailure { code: "tool_missing", reason: "tool_missing".into(), message: gcp_message(&Trouble::ToolMissing, &req.project, command.as_deref()) },
        k => StartFailure { code: "forward_failed", reason: "start_failed".into(), message: format!("gcloud could not be started: {k}") },
    })?;
    let stderr = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let ready = Arc::new(Mutex::new(Some(ready_tx)));
    // Both streams are watched for the line (see the module); standard output is never kept, standard error only for the
    // classification of a failure.
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let watch_lines = |stream: Box<dyn tokio::io::AsyncRead + Send + Unpin>, keep: Option<Arc<Mutex<String>>>| {
        let (ready, open) = (ready.clone(), open.clone());
        open.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains(READY_LINE) {
                    if let Some(tx) = ready.lock().unwrap_or_else(|p| p.into_inner()).take() {
                        let _ = tx.send(());
                    }
                } else if let Some(k) = &keep {
                    let mut k = k.lock().unwrap_or_else(|p| p.into_inner());
                    if k.len() < MAX_STDERR {
                        k.push_str(&line);
                        k.push('\n');
                    }
                }
            }
            // The last stream closed without the line: dropping the sender tells the waiter the CLI ended.
            if open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                ready.lock().unwrap_or_else(|p| p.into_inner()).take();
            }
        });
    };
    if let Some(out) = child.stdout.take() {
        watch_lines(Box::new(out), None);
    }
    if let Some(err) = child.stderr.take() {
        watch_lines(Box::new(err), Some(stderr.clone()));
    }
    drop(ready);
    let outcome = tokio::select! {
        p = tokio::time::timeout(READY_LIMIT, ready_rx) => match p {
            Ok(Ok(())) => Ok(()),
            // Both streams closed without the line: gcloud ended.
            Ok(Err(_)) => Err(false),
            Err(_) => Err(true),
        },
        _ = child.wait() => Err(false),
    };
    match outcome {
        Ok(()) => {
            if let Some((message, reason)) = port_taken("gcloud", local_port) {
                end(&mut child, &mut group).await;
                return Err(StartFailure { code: "forward_failed", reason: reason.into(), message });
            }
            Ok(Running { child, group, stderr })
        }
        Err(timed_out) => {
            group.kill();
            let _ = child.start_kill();
            let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await.ok().and_then(Result::ok);
            // The reader of standard error may still be copying the last lines.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let text = stderr.lock().unwrap_or_else(|p| p.into_inner()).clone();
            // A gcloud that ended with 0 but never listened is still a failure.
            let code = if timed_out { None } else { Some(status.and_then(|s| s.code()).filter(|c| *c != 0).unwrap_or(1)) };
            let out = LocalOutput { exit_code: code, stderr: text, timed_out, ..LocalOutput::default() };
            Err(classify(&out, first, req, login))
        }
    }
}

/// Waits for the end of gcloud or for the close; starts it again after an end of its own (see the module).
#[allow(clippy::too_many_arguments)]
async fn supervise(shared: Arc<Shared>, mut running: Running, program: LocalProgram, args: Vec<String>, req: IapRequest, login: Option<String>, mut close: watch::Receiver<Option<String>>, rec: Recorder) {
    let mut restarts: Vec<Instant> = Vec::new();
    let reason = loop {
        let closed = tokio::select! {
            _ = running.child.wait() => None,
            c = close.wait_for(Option::is_some) => Some(c.ok().and_then(|r| r.clone()).unwrap_or_else(|| "closed".into())),
        };
        if let Some(why) = closed {
            // A termination signal lets gcloud close its connections to IAP; then the kill.
            end(&mut running.child, &mut running.group).await;
            break why;
        }
        running.group.kill();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let text = running.stderr.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let code = running.child.try_wait().ok().flatten().and_then(|s| s.code());
        let died = classify(&LocalOutput { exit_code: Some(code.filter(|c| *c != 0).unwrap_or(1)), stderr: text, ..LocalOutput::default() }, false, &req, login.as_deref()).reason;
        restarts.retain(|t| t.elapsed() < RESTART_WINDOW);
        if restarts.len() >= RESTARTS {
            break format!("gcloud compute start-iap-tunnel ended {} times within {} s ({died})", RESTARTS + 1, RESTART_WINDOW.as_secs());
        }
        restarts.push(Instant::now());
        rec.record(IAP_RESTARTED, json!({"local_port": shared.local_port, "reason": died, "restarts": restarts.len()}));
        // A close that came while gcloud was down wins over the restart.
        if close.borrow().is_some() {
            break close.borrow().clone().unwrap_or_default();
        }
        match start(&program, &args, shared.local_port, &req, login.as_deref(), false).await {
            Ok(r) => running = r,
            Err(f) => break format!("gcloud compute start-iap-tunnel ended ({died}) and could not be started again ({}): {}", f.reason, f.message),
        }
    };
    rec.record(IAP_CLOSED, json!({"local_port": shared.local_port, "reason": reason, "restarts": restarts.len()}));
    let _ = shared.ended.send(Some(reason));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> IapRequest {
        IapRequest { project: "shop-prod-123".into(), zone: "europe-west1-b".into(), instance: "grafana-1".into(), port: 3000, session: "ai-panel".into() }
    }

    #[test]
    fn a_request_holds_only_names_and_ports() {
        let r = ok();
        assert!(r.check().is_ok());
        assert_eq!(r.remote(), "europe-west1-b/grafana-1:3000");
        for bad in [
            IapRequest { project: "--impersonate-service-account=x".into(), ..ok() },
            IapRequest { project: "Shop".into(), ..ok() },
            IapRequest { zone: "europe-west1".into(), ..ok() },
            IapRequest { zone: "--zone=x".into(), ..ok() },
            IapRequest { instance: "-x".into(), ..ok() },
            IapRequest { instance: "Grafana".into(), ..ok() },
            IapRequest { instance: "a b".into(), ..ok() },
            IapRequest { instance: String::new(), ..ok() },
            IapRequest { port: 0, ..ok() },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn failures_are_fixed_sentences() {
        let out = |text: &str| LocalOutput { exit_code: Some(1), stderr: text.into(), ..LocalOutput::default() };
        let r = ok();
        let f = classify(&out("ERROR: (gcloud.compute.start-iap-tunnel) Error while connecting [4003: 'failed to connect to backend']. (Failed to connect to port 3000)\n"), true, &r, Some("user"));
        assert_eq!((f.code, f.reason.as_str()), ("forward_failed", "iap_backend_unreachable"));
        assert!(f.message.contains("35.235.240.0/20") && f.message.contains("3000"), "{f:?}");
        let f = classify(&out("ERROR: (gcloud.compute.start-iap-tunnel) Error while connecting [4033: 'not authorized'].\n"), true, &r, Some("user"));
        assert_eq!((f.code, f.reason.as_str()), ("forward_failed", "iap_not_allowed"));
        assert!(f.message.contains("roles/iap.tunnelResourceAccessor"), "{f:?}");
        let f = classify(&out("ERROR: (gcloud.compute.start-iap-tunnel) There was a problem refreshing your current auth tokens: Reauthentication failed. alice@example.test\nPlease run:\n\n  $ gcloud auth login\n"), true, &r, Some("user"));
        assert_eq!((f.code, f.reason.as_str()), ("login_expired", "login_expired"));
        assert!(f.message.contains("gcloud auth login") && !f.message.contains("alice"), "{f:?}");
        let f = classify(&out("ERROR: (gcloud.compute.start-iap-tunnel) Could not fetch resource:\n - The resource 'projects/shop-prod-123/zones/europe-west1-b/instances/grafana-1' was not found\n"), true, &r, None);
        assert_eq!(f.reason, "not_found");
        let f = classify(&LocalOutput { timed_out: true, ..LocalOutput::default() }, true, &r, None);
        assert_eq!(f.reason, "needs_person");
    }
}

/// On Windows the CLI's whole process tree ends with the forward (job-vesg); see [`crate::tree::stand_in`].
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_the_cli_started_ends_with_the_forward() {
        let req = IapRequest { project: "shop-prod-123".into(), zone: "europe-west1-b".into(), instance: "grafana-1".into(), port: 3000, session: "ai-panel".into() };
        let req = &req;
        crate::tree::stand_in::check(
            READY_LINE,
            |program, port| async move { start(&program, &[], port, req, None, true).await.ok() },
            |mut r| async move { end(&mut r.child, &mut r.group).await },
        )
        .await;
    }
}
