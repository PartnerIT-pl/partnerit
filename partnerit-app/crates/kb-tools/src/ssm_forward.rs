//! Session Manager port forwarding run and supervised by the core (job-m9st): the way a web session reaches a panel on a
//! private AWS host (an EC2 instance in a private subnet, or a host the instance reaches, such as an internal load
//! balancer), as a person does with `aws ssm start-session --document-name AWS-StartPortForwardingSession...` in a
//! terminal. The web tools ask for it through the services (`partnerit-services`, `web_ssm.rs`); an agent never runs
//! `aws ssm start-session` in its own shell. The counterpart of [`crate::kube_forward`] for cloud accounts.
//!
//! # The rules of a profile are those of PartnerIT's `aws` commands
//!
//! - Only a profile of this core that is linked to an account of the registry is used ([`KnowledgeLayer::linked_profiles`]).
//!   An unlinked one is refused with what to do (link it with `kb_add_cloud_account`, or ask the user); nothing runs.
//! - A profile whose account is not certain (`moved`, `ambiguous`) is refused, as for a collection.
//! - An account outside the agent's workspace is asked about through the workspace gate
//!   ([`partnerit_tool_common::workspace::WorkspaceGate::records`], protocol `cloud`), as linking a profile asks. The
//!   person's own session asks nobody.
//! - An expired SSO login is a refusal with the person's command (`aws sso login --profile <name>`); PartnerIT never
//!   starts it. A missing `session-manager-plugin` is `tool_missing` with where to get it.
//!
//! # The process
//!
//! `aws ssm start-session --target <instance> --document-name AWS-StartPortForwardingSession[ToRemoteHost] --parameters
//! <json> --profile <profile> [--region <region>]`: no shell, no standard input, the core's environment without its own
//! `PARTNERIT_*` settings plus the fixed variables of PartnerIT's `aws` ([`partnerit_kb::aws::AWS_ENV`]), the program's
//! own process group (Unix; the CLI starts `session-manager-plugin` as its child, so both are in it) or no console window
//! (Windows), as [`crate::kube_forward`] starts `kubectl`.
//!
//! The local port is chosen by the core (a free port on 127.0.0.1 at the start) and passed as `localPortNumber`, rather
//! than `0` and reading the plugin's choice: every plugin version honours a given port, and a restart uses the same one so
//! the web session's route stays right. The plugin listens on `localhost`. The forward is ready when the plugin prints
//! `Waiting for connections...`. Standard output is read to its end all the time and never kept: it names the Session
//! Manager session, whose identifier carries the IAM user's or role session's name. Standard error is kept only to classify
//! a failure (only fixed sentences of PartnerIT reach a message, never the CLI's text) and is never recorded.
//!
//! `--parameters` is given in the JSON form of the AWS documentation (`{"portNumber":["8080"],...}`) rather than the
//! shorthand `portNumber=8080,...` the brief named: the JSON form cannot be split by a comma in a value, and no shell
//! is involved, so the quotes need no escaping.
//!
//! The local end is a TCP port, which every local user of the core's computer could connect to while it is open: the plugin
//! offers nothing else, as `kubectl` does not. Said in the README.
//! Another account could also listen on it itself while the tool does not yet, or not any more: see [`crate::kube_forward`]
//! for the check (`port_taken`).
//!
//! When the CLI ends on its own (the session timed out, the instance was stopped, the network dropped), the core starts it
//! again on the same local port, at most [`RESTARTS`] times in [`RESTART_WINDOW`]; after that, or when the restart fails,
//! the forward ends and the web session ends with it. [`SsmForward::close`] ends it with the session: a termination
//! signal first, so the plugin ends the Session Manager session on AWS's side, and a kill after [`TERM_GRACE`]. A
//! deliberate difference from [`crate::kube_forward`], which kills at once: a killed plugin leaves its session open on
//! AWS's side until the idle timeout of the account.
//!
//! # Audit records
//!
//! Each names the conversation (none for the person's session), the user and the account (`host_id`):
//! - `ssm_forward_opened` {session, profile, region, target, document, remote_host, port, local_port, command, by};
//! - `ssm_forward_failed` {session, profile, region, target, document, remote_host, port, command, by, reason} (nothing
//!   was opened);
//! - `ssm_forward_restarted` {session, profile, local_port, reason, restarts};
//! - `ssm_forward_closed` {session, profile, local_port, reason, restarts}.
//!
//! `command` is the exact command line ([`crate::local::shown_command`]): names, an instance id and ports, never a
//! credential. `reason` is a state (`login_expired`, `plugin_missing`, `target_not_connected`, ...) or a sentence of
//! PartnerIT's; never the output of the CLI or the plugin.

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_audit::{Context, Event};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::{oneshot, watch};

use crate::aws::{aws_message, aws_trouble_of, LinkedProfile};
use crate::collect::Refusal;
use crate::kube::Trouble;
use crate::kube_forward::{port_taken, ForwardBy, PORT_TAKEN_ADVICE};
use crate::layer::KnowledgeLayer;
use crate::local::{shown_command, LocalOutput, LocalProgram};
use crate::reader::{CLOUD, OUTSIDE};

pub const SSM_OPENED: &str = "ssm_forward_opened";
pub const SSM_FAILED: &str = "ssm_forward_failed";
pub const SSM_RESTARTED: &str = "ssm_forward_restarted";
pub const SSM_CLOSED: &str = "ssm_forward_closed";

/// The documents of Session Manager port forwarding.
pub const DOCUMENT: &str = "AWS-StartPortForwardingSession";
pub const DOCUMENT_REMOTE: &str = "AWS-StartPortForwardingSessionToRemoteHost";

/// How long the CLI may take to print `Waiting for connections`: a credential helper and a slow endpoint included.
pub const READY_LIMIT: Duration = Duration::from_secs(30);
/// How many times a forward that ended on its own is started again within [`RESTART_WINDOW`].
pub const RESTARTS: usize = 3;
pub const RESTART_WINDOW: Duration = Duration::from_secs(120);
/// How long the plugin has to end its session after the termination signal.
pub const TERM_GRACE: Duration = Duration::from_secs(3);
/// Most bytes of standard error kept for the classification of a failure.
const MAX_STDERR: usize = 16 * 1024;

/// What the plugin prints once it listens.
const READY_LINE: &str = "Waiting for connections";
/// What the CLI prints when it cannot find the plugin.
const PLUGIN_MISSING: &str = "SessionManagerPlugin is not found";

/// A forward someone asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsmRequest {
    /// The name of a linked AWS profile of this core.
    pub profile: String,
    /// The instance (`i-...`) or managed node (`mi-...`) the session runs on.
    pub target: String,
    /// The port on the instance, or on `remote_host`.
    pub port: u16,
    /// A host the instance connects to (`AWS-StartPortForwardingSessionToRemoteHost`); `None`: the instance itself.
    pub remote_host: Option<String>,
    /// The web session's name: the forward is shown and recorded with it.
    pub session: String,
}

impl SsmRequest {
    /// `<instance>:<port>` or `<instance>/<host>:<port>`, as the knowledge base records the way in.
    pub fn remote(&self) -> String {
        match &self.remote_host {
            Some(h) => format!("{}/{h}:{}", self.target, self.port),
            None => format!("{}:{}", self.target, self.port),
        }
    }

    pub fn document(&self) -> &'static str {
        if self.remote_host.is_some() {
            DOCUMENT_REMOTE
        } else {
            DOCUMENT
        }
    }

    /// Nothing in the request reaches the CLI as an option or a second parameter. `Err` with the reason.
    pub fn check(&self) -> Result<(), String> {
        let p = &self.profile;
        if p.is_empty() || p.len() > 128 || p.starts_with('-') || p.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("`profile` {p:?} is not the name of an AWS profile"));
        }
        if !partnerit_kb::valid_aws_instance_id(&self.target) {
            return Err(format!("`target` {:?} is not an instance id (i- and 8 or 17 hexadecimal digits, or mi- and 17 for a managed node)", self.target));
        }
        if let Some(h) = &self.remote_host {
            if !partnerit_kb::valid_aws_remote_host(h) {
                return Err(format!("`remote_host` {h:?} is not a DNS name or an IPv4 address"));
            }
        }
        if self.port == 0 {
            return Err("`port` 0 is not a port to forward to".into());
        }
        Ok(())
    }

    /// `--parameters` in the JSON form of the AWS documentation (see the module).
    fn parameters(&self, local_port: u16) -> String {
        let mut p = json!({"portNumber": [self.port.to_string()], "localPortNumber": [local_port.to_string()]});
        if let Some(h) = &self.remote_host {
            p["host"] = json!([h]);
        }
        p.to_string()
    }
}

/// What every record of one forward names.
#[derive(Clone)]
struct Recorder {
    layer: Arc<KnowledgeLayer>,
    ctx: Context,
    session: String,
    profile: String,
}

impl Recorder {
    fn record(&self, kind: &str, mut data: Value) {
        data["session"] = json!(self.session);
        data["profile"] = json!(self.profile);
        let _ = self.layer.audit.append(&self.ctx, Event::Unknown { kind: kind.into(), data });
    }
}

/// One Session Manager port forward the core runs.
#[derive(Clone)]
pub struct SsmForward(Arc<Shared>);

struct Shared {
    local_port: u16,
    profile: String,
    record: String,
    remote: String,
    ended: watch::Sender<Option<String>>,
    close: watch::Sender<Option<String>>,
}

impl SsmForward {
    /// The TCP port on 127.0.0.1 the forward listens on.
    pub fn local_port(&self) -> u16 {
        self.0.local_port
    }
    /// The profile it runs with.
    pub fn profile(&self) -> &str {
        &self.0.profile
    }
    /// The account record the profile reaches.
    pub fn record(&self) -> &str {
        &self.0.record
    }
    /// `<instance>:<port>` or `<instance>/<host>:<port>`.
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
    /// Ends it (safe to call twice: the first reason is recorded) and waits until the CLI has ended.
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

/// A started CLI.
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

/// What the output of a start says about its failure. `first`: nothing of this forward has run yet, so a CLI still silent
/// at its time limit waits for a person (an MFA code, a browser). Only fixed sentences are kept (see the module).
pub fn classify(out: &LocalOutput, first: bool, req: &SsmRequest, login: Option<&str>) -> StartFailure {
    let err = &out.stderr;
    let f = |code: &'static str, reason: &str, message: String| StartFailure { code, reason: reason.into(), message };
    if err.contains(PLUGIN_MISSING) {
        return f(
            "tool_missing",
            "plugin_missing",
            "the Session Manager plugin (session-manager-plugin) is not installed on this core, or not in the core's PATH; the person installs it as the AWS documentation \"Install the Session Manager plugin for the AWS CLI\" says".into(),
        );
    }
    if err.contains("TargetNotConnected") {
        return f(
            "forward_failed",
            "target_not_connected",
            format!("the instance {} is not connected to Session Manager: it is stopped, has no SSM Agent, no instance profile that allows Session Manager, or no way to the Systems Manager endpoints", req.target),
        );
    }
    if err.contains("InvalidTarget") {
        return f("forward_failed", "invalid_target", format!("AWS does not know the target {} in this account and region, or it is not a managed node", req.target));
    }
    if err.contains("InvalidDocument") || err.contains("document") && err.contains("does not exist") {
        return f("forward_failed", "invalid_document", format!("the document {} is not available in this account and region", req.document()));
    }
    match aws_trouble_of(out, first) {
        None => f("forward_failed", "ended", "aws ssm start-session ended without forwarding a port".into()),
        Some(Trouble::ToolMissing) => f("tool_missing", "tool_missing", aws_message(&Trouble::ToolMissing, &req.profile, login)),
        Some(t @ Trouble::LoginExpired) => f("login_expired", "login_expired", aws_message(&t, &req.profile, login)),
        Some(Trouble::NotReadable) => f("forward_failed", "not_allowed", format!("the credentials of the profile {} may not start a Session Manager session to {} (ssm:StartSession)", req.profile, req.target)),
        Some(t) => f("forward_failed", t.state(), aws_message(&t, &req.profile, login)),
    }
}

/// A free TCP port on 127.0.0.1 now.
fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

impl KnowledgeLayer {
    /// Opens a Session Manager port forward for a web session (see the module). `Err` when nothing runs: the refusal's
    /// code is `usage`, `unavailable`, `unknown_profile`, `not_linked`, `profile_unusable`, `outside_workspace`,
    /// `login_expired`, `tool_missing` or `forward_failed`, and its message is for the agent (or the person).
    pub async fn open_ssm_forward(self: &Arc<Self>, by: ForwardBy<'_>, req: &SsmRequest) -> Result<SsmForward, Refusal> {
        req.check().map_err(|why| Refusal::new("usage", format!("{why}. Nothing was opened.")))?;
        let Some(setup) = self.aws_setup().cloned() else {
            return Err(Refusal::new("unavailable", "This core has no access to the AWS files, so no Session Manager forward can be opened. Nothing was opened. Tell the user."));
        };
        // A file that changed since the last discovery is read first, so a profile the person just added is known.
        if self.aws_files_changed() {
            self.discover_profiles(crate::kube::Asker::Core).await;
        }
        let linked = self.ssm_profile(req)?;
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
        let rec = Recorder { layer: self.clone(), ctx, session: req.session.clone(), profile: linked.profile.clone() };
        let local_port = free_port().map_err(|e| Refusal::new("forward_failed", format!("No free local port for the forward: {}. Nothing was opened. Tell the user.", e.kind())))?;
        let mut args = vec!["ssm".to_string(), "start-session".into(), "--target".into(), req.target.clone(), "--document-name".into(), req.document().into(), "--parameters".into(), req.parameters(local_port), "--profile".into(), linked.profile.clone()];
        if let Some(r) = &linked.region {
            args.extend(["--region".to_string(), r.clone()]);
        }
        let command = shown_command(&setup.program.name(), &args);
        let data = || json!({"region": linked.region, "target": req.target, "document": req.document(), "remote_host": req.remote_host, "port": req.port, "command": command, "by": by.name()});
        let login = linked.login.clone();
        let running = match start(&setup.program, &args, local_port, req, login.as_deref(), true).await {
            Ok(r) => r,
            Err(f) => {
                let mut d = data();
                d["reason"] = json!(f.reason);
                rec.record(SSM_FAILED, d);
                let advice = match f.code {
                    "login_expired" => " Ask the user to log in; do not run aws sso login or any other login yourself.",
                    "tool_missing" => " Tell the user.",
                    _ => match f.reason.as_str() {
                        "port_taken" => PORT_TAKEN_ADVICE,
                        "needs_person" | "unreachable" => " Ask the user; do not start aws ssm start-session yourself.",
                        _ => " Check the instance id, the port and the remote host, or ask the user. Do not start aws ssm start-session yourself.",
                    },
                };
                return Err(Refusal::new(f.code, format!("aws ssm start-session to {} with the profile {} did not start: {}. Nothing was opened.{advice}", req.remote(), linked.profile, f.message)));
            }
        };
        let mut d = data();
        d["local_port"] = json!(local_port);
        rec.record(SSM_OPENED, d);
        let (ended, _) = watch::channel(None);
        let (close, close_rx) = watch::channel(None);
        let shared = Arc::new(Shared { local_port, profile: linked.profile.clone(), record: linked.record.clone(), remote: req.remote(), ended, close });
        tokio::spawn(supervise(shared.clone(), running, setup.program.clone(), args, req.clone(), login, close_rx, rec));
        Ok(SsmForward(shared))
    }

    /// The linked profile a request names (see the module).
    fn ssm_profile(&self, req: &SsmRequest) -> Result<LinkedProfile, Refusal> {
        let name = crate::targets::name(&req.profile);
        // Only `aws` bindings: a Google Cloud project or an Azure subscription could carry the same text (job-ngw7).
        let linked: Vec<LinkedProfile> = self.linked_profiles().into_iter().filter(|l| l.provider == "aws" && l.profile == req.profile).collect();
        // The binding to use first: a confirmed one, else the newest (the order of `linked_profiles_for`).
        let Some(l) = linked.iter().find(|l| l.state.as_deref() == Some("ok")).or(linked.first()).cloned() else {
            let known = self.profiles().profiles.iter().any(|p| p.provider == "aws" && p.profile == req.profile);
            return Err(if known {
                Refusal::new("not_linked", format!("The AWS profile {name} is not linked to an account of PartnerIT's registry, so the core does not forward through it. Nothing was opened. Link it with kb_add_cloud_account when your work needs that account, or ask the user."))
            } else {
                Refusal::new("unknown_profile", format!("This core has no AWS profile {name}. Nothing was opened. kb_targets lists the AWS profiles of this core and the accounts they reach; ask the user when the account you need is not there. Do not create a profile."))
            });
        };
        if matches!(l.state.as_deref(), Some("moved" | "ambiguous")) {
            return Err(Refusal::new("profile_unusable", format!("The AWS profile {name} now reaches another account than the one it is linked to, or its account is not certain. Nothing was opened. Do not use this profile; ask the user.")));
        }
        Ok(l)
    }
}

/// Starts the CLI and waits for the plugin's `Waiting for connections`.
async fn start(program: &LocalProgram, args: &[String], local_port: u16, req: &SsmRequest, login: Option<&str>, first: bool) -> Result<Running, StartFailure> {
    let mut cmd = tokio::process::Command::new(&program.program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    for (k, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("PARTNERIT_")) {
        cmd.env_remove(k);
    }
    cmd.envs(program.env.iter().map(|(k, v)| (k, v)));
    if let Some(d) = program.directory.as_ref().filter(|d| d.is_dir()) {
        cmd.current_dir(d);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let mut child = cmd.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => StartFailure { code: "tool_missing", reason: "tool_missing".into(), message: aws_message(&Trouble::ToolMissing, &req.profile, login) },
        k => StartFailure { code: "forward_failed", reason: "start_failed".into(), message: format!("aws could not be started: {k}") },
    })?;
    let mut group = Group(child.id());
    let stderr = Arc::new(Mutex::new(String::new()));
    if let Some(mut err) = child.stderr.take() {
        let keep = stderr.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = err.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut k = keep.lock().unwrap_or_else(|p| p.into_inner());
                if k.len() < MAX_STDERR {
                    k.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            }
        });
    }
    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    if let Some(out) = child.stdout.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            let mut ready = Some(ready_tx);
            // Read to the end and keep nothing: the plugin prints the session's identifier and a line per connection.
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains(READY_LINE) {
                    if let Some(tx) = ready.take() {
                        let _ = tx.send(());
                    }
                }
            }
        });
    }
    let outcome = tokio::select! {
        p = tokio::time::timeout(READY_LIMIT, ready_rx) => match p {
            Ok(Ok(())) => Ok(()),
            // Standard output closed without the line: the CLI ended.
            Ok(Err(_)) => Err(false),
            Err(_) => Err(true),
        },
        _ = child.wait() => Err(false),
    };
    match outcome {
        Ok(()) => {
            if let Some((message, reason)) = port_taken("the Session Manager plugin", local_port) {
                end(&mut child, &mut group).await;
                return Err(StartFailure { code: "forward_failed", reason: reason.into(), message });
            }
            Ok(Running { child, group, stderr })
        }
        Err(timed_out) => {
            group.kill();
            let _ = child.start_kill();
            let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await.ok().and_then(Result::ok);
            // The reader of standard error may still be copying the last bytes.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let text = stderr.lock().unwrap_or_else(|p| p.into_inner()).clone();
            // A CLI that ended with 0 but never listened is still a failure.
            let code = if timed_out { None } else { Some(status.and_then(|s| s.code()).filter(|c| *c != 0).unwrap_or(1)) };
            let out = LocalOutput { exit_code: code, stderr: text, timed_out, ..LocalOutput::default() };
            Err(classify(&out, first, req, login))
        }
    }
}

/// Waits for the end of the CLI or for the close; starts it again after an end of its own (see the module).
#[allow(clippy::too_many_arguments)]
async fn supervise(shared: Arc<Shared>, mut running: Running, program: LocalProgram, args: Vec<String>, req: SsmRequest, login: Option<String>, mut close: watch::Receiver<Option<String>>, rec: Recorder) {
    let mut restarts: Vec<Instant> = Vec::new();
    let reason = loop {
        let closed = tokio::select! {
            _ = running.child.wait() => None,
            c = close.wait_for(Option::is_some) => Some(c.ok().and_then(|r| r.clone()).unwrap_or_else(|| "closed".into())),
        };
        if let Some(why) = closed {
            // The plugin ends its Session Manager session on a termination signal (see the module); then the kill.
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
            break format!("aws ssm start-session ended {} times within {} s ({died})", RESTARTS + 1, RESTART_WINDOW.as_secs());
        }
        restarts.push(Instant::now());
        rec.record(SSM_RESTARTED, json!({"local_port": shared.local_port, "reason": died, "restarts": restarts.len()}));
        // A close that came while the CLI was down wins over the restart.
        if close.borrow().is_some() {
            break close.borrow().clone().unwrap_or_default();
        }
        match start(&program, &args, shared.local_port, &req, login.as_deref(), false).await {
            Ok(r) => running = r,
            Err(f) => break format!("aws ssm start-session ended ({died}) and could not be started again ({}): {}", f.reason, f.message),
        }
    };
    rec.record(SSM_CLOSED, json!({"local_port": shared.local_port, "reason": reason, "restarts": restarts.len()}));
    let _ = shared.ended.send(Some(reason));
}

/// The process group of one CLI and its plugin (Unix); on Windows the CLI is ended by its handle. Shared with
/// [`crate::iap_forward`] (job-3ie8).
pub(crate) struct Group(pub(crate) Option<u32>);

impl Group {
    fn pid(&self) -> Option<i32> {
        self.0.and_then(|p| i32::try_from(p).ok()).filter(|p| *p > 1)
    }

    /// A termination signal to the group; it stays known for the kill.
    pub(crate) fn terminate(&self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid() {
            // SAFETY: a signal to the process group the child leads (`process_group(0)`); an error (gone) is ignored.
            unsafe { libc::kill(-pid, libc::SIGTERM) };
        }
    }

    pub(crate) fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid() {
            // SAFETY: as in `terminate`.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        self.0 = None;
    }
}

/// Ends a CLI: a termination signal, then a kill after [`TERM_GRACE`]. Shared with [`crate::iap_forward`] and
/// [`crate::bastion_forward`].
pub(crate) async fn end(child: &mut tokio::process::Child, group: &mut Group) {
    group.terminate();
    if tokio::time::timeout(TERM_GRACE, child.wait()).await.is_err() {
        group.kill();
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }
    group.kill();
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> SsmRequest {
        SsmRequest { profile: "shop-sso".into(), target: "i-0123456789abcdef0".into(), port: 8080, remote_host: None, session: "ai-panel".into() }
    }

    #[test]
    fn a_request_holds_only_names_ids_and_ports() {
        let r = ok();
        assert!(r.check().is_ok());
        assert_eq!((r.remote(), r.document()), ("i-0123456789abcdef0:8080".to_string(), DOCUMENT));
        let remote = SsmRequest { remote_host: Some("internal-lb.eu-central-1.elb.amazonaws.com".into()), port: 443, ..ok() };
        assert!(remote.check().is_ok());
        assert_eq!((remote.remote(), remote.document()), ("i-0123456789abcdef0/internal-lb.eu-central-1.elb.amazonaws.com:443".to_string(), DOCUMENT_REMOTE));
        // Compared as values: the order of the keys depends on which crates are built together with this one.
        let parameters: serde_json::Value = serde_json::from_str(&remote.parameters(41000)).unwrap();
        assert_eq!(parameters, serde_json::json!({"host": ["internal-lb.eu-central-1.elb.amazonaws.com"], "localPortNumber": ["41000"], "portNumber": ["443"]}));
        assert!(SsmRequest { target: "i-01234567".into(), ..ok() }.check().is_ok());
        assert!(SsmRequest { target: "mi-0123456789abcdef0".into(), ..ok() }.check().is_ok());
        for bad in [
            SsmRequest { profile: "--debug".into(), ..ok() },
            SsmRequest { profile: String::new(), ..ok() },
            SsmRequest { profile: "a b".into(), ..ok() },
            SsmRequest { target: "i-XYZ".into(), ..ok() },
            SsmRequest { target: "--target=i-0123456789abcdef0".into(), ..ok() },
            SsmRequest { target: "i-0123456789abcdef".into(), ..ok() },
            SsmRequest { remote_host: Some("a,host=b".into()), ..ok() },
            SsmRequest { remote_host: Some("-x".into()), ..ok() },
            SsmRequest { remote_host: Some("::1".into()), ..ok() },
            SsmRequest { port: 0, ..ok() },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn failures_are_fixed_sentences() {
        let out = |text: &str| LocalOutput { exit_code: Some(255), stderr: text.into(), ..LocalOutput::default() };
        let r = ok();
        let f = classify(&out("\nSessionManagerPlugin is not found. Please refer to SessionManager Documentation here: http://docs.aws.amazon.com/console/systems-manager/session-manager-plugin-not-found\n"), true, &r, Some("sso"));
        assert_eq!((f.code, f.reason.as_str()), ("tool_missing", "plugin_missing"));
        assert!(f.message.contains("session-manager-plugin") && !f.message.contains("http"), "{f:?}");
        let f = classify(&out("Error loading SSO Token: Token for https://corp.example.test/start does not exist"), true, &r, Some("sso"));
        assert_eq!((f.code, f.reason.as_str()), ("login_expired", "login_expired"));
        assert!(f.message.contains("aws sso login --profile shop-sso") && !f.message.contains("corp.example"), "{f:?}");
        let f = classify(&out("An error occurred (TargetNotConnected) when calling the StartSession operation: i-0123456789abcdef0 is not connected."), true, &r, None);
        assert_eq!((f.code, f.reason.as_str()), ("forward_failed", "target_not_connected"));
        let f = classify(&out("An error occurred (AccessDeniedException) when calling the StartSession operation: User: arn:aws:sts::111122223333:assumed-role/FAKE/alice is not authorized to perform: ssm:StartSession"), true, &r, None);
        assert_eq!(f.reason, "not_allowed");
        assert!(!f.message.contains("alice"), "{f:?}");
        let f = classify(&LocalOutput { timed_out: true, ..LocalOutput::default() }, true, &r, None);
        assert_eq!(f.reason, "needs_person");
    }
}
