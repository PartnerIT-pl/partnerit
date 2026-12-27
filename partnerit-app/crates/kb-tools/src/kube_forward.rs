//! `kubectl port-forward` run and supervised by the core (job-kps7): the way a web session reaches a panel that is reachable
//! only inside a Kubernetes cluster, as a person does with `kubectl port-forward` in a terminal. The web tools ask for it
//! through the services (`partnerit-services`, `web_kube.rs`); an agent never runs `kubectl port-forward` in its own shell.
//!
//! # The rules of a context are those of an agent's kubectl command
//!
//! - Only a context of this core that is linked to a cluster of the registry is used ([`KnowledgeLayer::linked_contexts`]).
//!   An unlinked one is refused with what to do (link it with `kb_add_cluster`, or ask the user); nothing runs.
//! - A context whose cluster is not certain (`moved`, `ambiguous`) is refused with the advice the guides give for a command.
//! - A cluster outside the agent's workspace is asked about through the workspace gate, as `kb_targets` with `verify` asks
//!   ([`partnerit_tool_common::workspace::WorkspaceGate::records`], protocol `kubernetes`). The person's own session asks
//!   nobody.
//! - `kubectl port-forward` is not held by the approval gate (`partnerit_classify::cloud`: it changes nothing in the
//!   cluster), so nothing is asked about the command itself.
//!
//! # The process
//!
//! `kubectl --kubeconfig <file> --context <context> -n <namespace> port-forward --address 127.0.0.1 service/<name> :<port>`:
//! no shell, no standard input (a credential plugin that wants to ask gets an end of file), the core's environment without its
//! own `PARTNERIT_*` settings plus kubectl's fixed variables, the program's own process group (Unix) or job object
//! without a console window (Windows, [`crate::tree`]), as [`crate::local`] starts its short commands. `kubectl` chooses a free port itself (`:<port>`); the forward is
//! ready when it prints `Forwarding from 127.0.0.1:<local> -> <port>`. Standard output is read to its end all the time (it
//! prints one line per connection); standard error is kept only to classify a failure ([`crate::kube::Trouble`]: only
//! `kubectl`'s own line is ever shown, never what a credential plugin printed) and is never recorded.
//!
//! The local end is a TCP port on 127.0.0.1, which every local user of the core's computer could connect to while it is
//! open: `kubectl` offers nothing else (no Unix socket, no credential). A deliberate difference from the SSH tunnel of the
//! web sessions, whose local end is a private Unix socket on Unix (job-rrg.3).
//!
//! # Why the local end stays a TCP port (job-e7hz)
//!
//! Looked for on 2026-12-27 in the sources of the four tools: none takes a Unix socket or a listener the core made, for a
//! forward PartnerIT can start.
//! - `kubectl port-forward` listens with `net.Listen("tcp4")` on an IP address (`--address`); nothing else.
//! - `session-manager-plugin` can listen on a Unix socket (`localConnectionType`), but reads that from what the Session
//!   Manager document sends back, and the AWS port forwarding documents have no such parameter: it needs a document of
//!   one's own in every account. `AWS-StartSSHSession` carries one connection over standard input and output, but not to a
//!   host behind the instance, and is another permission.
//! - `gcloud compute start-iap-tunnel` has `--listen-on-stdin` (one connection), a hidden option without a promise to stay.
//!   It is a new gcloud with its own login for each connection of a browser that opens six and more for one page.
//! - `az network bastion tunnel` binds a TCP socket of `localhost`; nothing else.
//!
//! What the core could do around them: it cannot ask a foreign listener who connects to it, and a look at the
//! system's list of connections comes after the fact, so neither is protection. A network namespace without privileges
//! makes the loopback private on Linux, but needs `pasta` or `slirp4netns` beside it, is forbidden by default on Ubuntu, and
//! cuts the tool off from a proxy or an API server on the computer's own 127.0.0.1. For a cluster the core could speak the
//! port-forward protocol itself over `kubectl proxy --unix-socket`; that asks for another right (`get` instead of `create` on
//! `pods/portforward` in many clusters), so logins that work today would stop. So the limit stays.
//!
//! Another account could also listen on the port itself while `kubectl` does not: between a restart's two processes. So
//! when `kubectl` says it is ready the core looks whose listener it is ([`partnerit_local_owner`]; Linux and Windows,
//! macOS does not tell) and ends the forward when it is another account's; the web session asks again at every
//! connection.
//!
//! When `kubectl` ends on its own (the pod behind the service was replaced, the connection to the API server dropped), the
//! core starts it again on the same local port, at most [`RESTARTS`] times in [`RESTART_WINDOW`]; after that, or when the
//! restart fails, the forward ends and the web session ends with it. [`PortForward::close`] ends it with the session.
//!
//! # Audit records
//!
//! Each names the conversation (none for the person's session), the user and the cluster (`host_id`):
//! - `kube_forward_opened` {session, context, kubeconfig, namespace, target, port, local_port, command, by};
//! - `kube_forward_failed` {session, context, namespace, target, port, command, by, reason} (nothing was opened);
//! - `kube_forward_restarted` {session, context, local_port, reason, restarts};
//! - `kube_forward_closed` {session, context, local_port, reason, restarts}.
//!
//! `command` is the exact command line ([`crate::local::shown_command`]): names and a path, never the content of the file.
//! `reason` is a state (`unreachable`, `login_expired`, ...) or a sentence of PartnerIT's; never `kubectl`'s output.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_audit::{Context, Event};
use partnerit_identity::ConversationId;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::{oneshot, watch};

use crate::collect::Refusal;
use crate::kube::{trouble_of, LinkedContext, Trouble};
use crate::layer::KnowledgeLayer;
use crate::local::{shown_command, LocalOutput, LocalProgram};
use crate::reader::{KUBERNETES, OUTSIDE};
use crate::tree::{self, Group};

pub const FORWARD_OPENED: &str = "kube_forward_opened";
pub const FORWARD_FAILED: &str = "kube_forward_failed";
pub const FORWARD_RESTARTED: &str = "kube_forward_restarted";
pub const FORWARD_CLOSED: &str = "kube_forward_closed";

/// How long `kubectl` may take to print `Forwarding from`: a credential plugin and a slow API server included.
pub const READY_LIMIT: Duration = Duration::from_secs(30);
/// How many times a forward that ended on its own is started again within [`RESTART_WINDOW`].
pub const RESTARTS: usize = 3;
pub const RESTART_WINDOW: Duration = Duration::from_secs(120);
/// What an agent does about [`port_taken`].
pub(crate) const PORT_TAKEN_ADVICE: &str = " Open the page once more: another port is chosen then. When it happens again, stop and tell the user.";
/// Most bytes of standard error kept for the classification of a failure.
const MAX_STDERR: usize = 16 * 1024;

/// What is forwarded to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardTarget {
    Service(String),
    Pod(String),
}

impl ForwardTarget {
    pub fn kind(&self) -> &'static str {
        match self {
            ForwardTarget::Service(_) => "service",
            ForwardTarget::Pod(_) => "pod",
        }
    }

    pub fn name(&self) -> &str {
        match self {
            ForwardTarget::Service(n) | ForwardTarget::Pod(n) => n,
        }
    }
}

/// A forward someone asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRequest {
    /// The name of a context of this core.
    pub context: String,
    /// Its configuration file as `kb_targets` names it (`~/.kube/config`), when several files have a context of that name.
    pub kubeconfig: Option<String>,
    pub namespace: String,
    pub target: ForwardTarget,
    /// The port of the service or the pod.
    pub port: u16,
    /// The web session's name: the forward is shown and recorded with it.
    pub session: String,
}

impl ForwardRequest {
    /// `<namespace>/<service|pod>/<name>:<port>`, as the knowledge base records the way in.
    pub fn remote(&self) -> String {
        format!("{}/{}/{}:{}", self.namespace, self.target.kind(), self.target.name(), self.port)
    }

    /// The names are Kubernetes names, so nothing in them reaches `kubectl` as an option. `Err` with the reason.
    pub fn check(&self) -> Result<(), String> {
        let c = &self.context;
        if c.is_empty() || c.len() > 253 || c.starts_with('-') || c.chars().any(char::is_control) {
            return Err(format!("`context` {c:?} is not the name of a kubectl context"));
        }
        if let Some(k) = &self.kubeconfig {
            if k.is_empty() || k.starts_with('-') || k.chars().any(char::is_control) {
                return Err("`kubeconfig` is not the path of a configuration file".into());
            }
        }
        if !partnerit_kb::valid_kubernetes_namespace(&self.namespace) {
            return Err(format!("`namespace` {:?} is not a Kubernetes namespace (a-z, 0-9 and '-', at most 63)", self.namespace));
        }
        if !partnerit_kb::valid_kubernetes_name(self.target.name()) {
            return Err(format!("the {} name {:?} is not a Kubernetes name (a-z, 0-9, '-' and '.')", self.target.kind(), self.target.name()));
        }
        if self.port == 0 {
            return Err("`port` 0 is not a port of a service or a pod".into());
        }
        Ok(())
    }
}

/// Who asks for a forward.
#[derive(Debug, Clone, Copy)]
pub enum ForwardBy<'a> {
    Agent(&'a ConversationId),
    /// The person's own web session, in the window.
    Person,
}

impl ForwardBy<'_> {
    pub(crate) fn name(self) -> &'static str {
        match self {
            ForwardBy::Agent(_) => "agent",
            ForwardBy::Person => "person",
        }
    }
}

/// What every record of one forward names.
#[derive(Clone)]
struct Recorder {
    layer: Arc<KnowledgeLayer>,
    ctx: Context,
    session: String,
    context: String,
}

impl Recorder {
    fn record(&self, kind: &str, mut data: Value) {
        data["session"] = json!(self.session);
        data["context"] = json!(self.context);
        let _ = self.layer.audit.append(&self.ctx, Event::Unknown { kind: kind.into(), data });
    }
}

/// One `kubectl port-forward` the core runs.
#[derive(Clone)]
pub struct PortForward(Arc<Shared>, #[allow(dead_code)] Arc<crate::local::CloseOnDrop>);

struct Shared {
    local_port: u16,
    context: String,
    record: String,
    remote: String,
    ended: watch::Sender<Option<String>>,
    close: watch::Sender<Option<String>>,
}

impl PortForward {
    /// The TCP port on 127.0.0.1 the forward listens on.
    pub fn local_port(&self) -> u16 {
        self.0.local_port
    }
    /// The context it runs with.
    pub fn context(&self) -> &str {
        &self.0.context
    }
    /// The cluster record the context reaches.
    pub fn record(&self) -> &str {
        &self.0.record
    }
    /// `<namespace>/<service|pod>/<name>:<port>`.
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
    /// Ends it (safe to call twice: the first reason is recorded) and waits until `kubectl` has ended.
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

/// A started `kubectl` and its local port.
struct Running {
    child: tokio::process::Child,
    group: Group,
    stderr: Arc<Mutex<String>>,
}

/// Why a start failed: a state or a message for the agent and the person, and the reason for the record.
struct StartFailure {
    message: String,
    reason: String,
}

fn failure(t: &Trouble) -> StartFailure {
    StartFailure { message: t.message(), reason: t.state().to_string() }
}

impl KnowledgeLayer {
    /// Opens a `kubectl port-forward` for a web session (see the module). `Err` when nothing runs: the refusal's code is
    /// `usage`, `tool_missing`, `unknown_context`, `not_linked`, `needs_kubeconfig`, `context_unusable`,
    /// `outside_workspace` or `forward_failed`, and its message is for the agent (or the person).
    pub async fn open_port_forward(self: &Arc<Self>, by: ForwardBy<'_>, req: &ForwardRequest) -> Result<PortForward, Refusal> {
        req.check().map_err(|why| Refusal::new("usage", format!("{why}. Nothing was opened.")))?;
        let Some(setup) = self.kube_setup().cloned() else {
            return Err(Refusal::new("tool_missing", "This core has no kubectl or no kubeconfig files, so no port-forward can be opened. Nothing was opened. Tell the user."));
        };
        // A file that changed since the last discovery is read first, so a context the person just added is known.
        if self.kube_files_changed() {
            self.discover_contexts(crate::kube::Asker::Core).await;
        }
        let linked = self.forward_context(req)?;
        if let ForwardBy::Agent(who) = by {
            if let Some(gate) = self.gate.get() {
                gate.records(who, KUBERNETES, std::slice::from_ref(&linked.record)).await.map_err(|r| Refusal::new(OUTSIDE, r.message))?;
            }
        }
        let record = self.registry().host(&linked.record);
        let conversation = match by {
            ForwardBy::Agent(who) => Some(who.clone()),
            ForwardBy::Person => None,
        };
        let ctx = Context {
            user_id: self.user_id(),
            conversation,
            system_id: record.as_ref().and_then(|r| if let [only] = r.systems.as_slice() { Some(only.clone()) } else { None }),
            host_id: Some(linked.record.clone()),
            session_key: None,
        };
        let rec = Recorder { layer: self.clone(), ctx, session: req.session.clone(), context: linked.context.clone() };
        let file = self.config_path(&linked.config).ok_or_else(|| Refusal::new("unknown_context", format!("The configuration file {:?} of the context is not on this core any more. Nothing was opened. Ask the user.", linked.config)))?;
        let base = vec!["--kubeconfig".to_string(), file, "--context".to_string(), linked.context.clone(), "-n".to_string(), req.namespace.clone(), "port-forward".to_string(), "--address".to_string(), "127.0.0.1".to_string(), format!("{}/{}", req.target.kind(), req.target.name())];
        let mut args = base.clone();
        args.push(format!(":{}", req.port));
        let command = shown_command(&setup.program.name(), &args);
        let data = || json!({"kubeconfig": linked.config, "namespace": req.namespace, "target": format!("{}/{}", req.target.kind(), req.target.name()), "port": req.port, "command": command, "by": by.name()});
        let (running, local_port) = match start(&setup.program, &args).await {
            Ok(r) => r,
            Err(f) => {
                let mut d = data();
                d["reason"] = json!(f.reason);
                rec.record(FORWARD_FAILED, d);
                let advice = match f.reason.as_str() {
                    "login_expired" | "needs_person" | "unreachable" => " Ask the user; do not log in or start kubectl yourself.",
                    "tool_missing" => " Tell the user.",
                    "port_taken" => PORT_TAKEN_ADVICE,
                    _ => " Check the namespace, the name and the port (kb_system lists the services of a system's namespaces), or ask the user.",
                };
                return Err(Refusal::new("forward_failed", format!("kubectl port-forward to {} with the context {:?} did not start: {}. Nothing was opened.{advice}", req.remote(), linked.context, f.message)));
            }
        };
        let mut d = data();
        d["local_port"] = json!(local_port);
        rec.record(FORWARD_OPENED, d);
        let (ended, _) = watch::channel(None);
        let (close, close_rx) = watch::channel(None);
        let shared = Arc::new(Shared { local_port, context: linked.context.clone(), record: linked.record.clone(), remote: req.remote(), ended, close });
        let mut restart_args = base;
        // The same local port again, so the web session's route stays right.
        restart_args.push(format!("{local_port}:{}", req.port));
        tokio::spawn(supervise(shared.clone(), running, setup.program.clone(), restart_args, close_rx, rec));
        Ok(PortForward(shared.clone(), Arc::new(crate::local::CloseOnDrop(shared.close.clone()))))
    }

    /// The linked context a request names (see the module).
    fn forward_context(&self, req: &ForwardRequest) -> Result<LinkedContext, Refusal> {
        let same_file = |f: &str| req.kubeconfig.as_deref().is_none_or(|w| w == f || (self.config_path(w).is_some() && self.config_path(w) == self.config_path(f)));
        let linked: Vec<LinkedContext> = self.linked_contexts().into_iter().filter(|l| l.context == req.context && same_file(&l.config)).collect();
        let name = crate::targets::name(&req.context);
        let l = match linked.as_slice() {
            [] => {
                let known = self.contexts().contexts.iter().any(|c| c.context == req.context && same_file(&c.config));
                return Err(if known {
                    Refusal::new("not_linked", format!("The context {name} is not linked to a cluster of PartnerIT's registry, so the core does not forward through it. Nothing was opened. Link it with kb_add_cluster when your work needs that cluster, or ask the user."))
                } else {
                    Refusal::new("unknown_context", format!("This core has no context {name}. Nothing was opened. kb_targets lists the contexts of this core and the clusters they reach; ask the user when the cluster you need is not there. Do not create a kubeconfig."))
                });
            }
            [one] => one.clone(),
            many => {
                let files: Vec<String> = many.iter().map(|l| l.config.clone()).collect();
                return Err(Refusal::new("needs_kubeconfig", format!("Several configuration files of this core have a linked context {name}: {}. Nothing was opened. Give `kubeconfig` with one of them.", files.join(", "))));
            }
        };
        if crate::targets::unusable(l.state.as_deref()) {
            let advice = crate::targets::state_advice(l.state.as_deref()).unwrap_or_default();
            return Err(Refusal::new("context_unusable", format!("Nothing was opened. {advice}")));
        }
        Ok(l)
    }
}

/// The sentence and the reason (`port_taken`) of a forward whose local port another account of this computer listens on,
/// once `tool` said it is ready; `None` when it does not, or when the system does not tell. Shared with
/// [`crate::ssm_forward`], [`crate::iap_forward`] and [`crate::bastion_forward`], whose port is free from the moment the
/// core chooses it until the tool listens.
pub(crate) fn port_taken(tool: &str, port: u16) -> Option<(String, &'static str)> {
    let who = partnerit_local_owner::taken(port)?;
    Some((format!("another account of this computer ({who}) listens on the local port {port}, not {tool}; the forward was ended and nothing was sent to that port"), "port_taken"))
}

/// Starts `kubectl` and waits for `Forwarding from 127.0.0.1:<port>`.
async fn start(program: &LocalProgram, args: &[String]) -> Result<(Running, u16), StartFailure> {
    let mut cmd = tokio::process::Command::new(&program.program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    for (k, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("PARTNERIT_")) {
        cmd.env_remove(k);
    }
    cmd.envs(program.env.iter().map(|(k, v)| (k, v)));
    if let Some(d) = program.directory.as_ref().filter(|d: &&PathBuf| d.is_dir()) {
        cmd.current_dir(d);
    }
    let (mut child, mut group) = tree::spawn(&mut cmd).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => failure(&Trouble::ToolMissing),
        k => StartFailure { message: format!("kubectl could not be started: {k}"), reason: "start_failed".into() },
    })?;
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
    let (ready_tx, ready_rx) = oneshot::channel::<u16>();
    if let Some(out) = child.stdout.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            let mut ready = Some(ready_tx);
            // Read to the end: kubectl prints a line for every connection and would stop on a full pipe.
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(port) = ready.is_some().then(|| forwarding_port(&line)).flatten() {
                    if let Some(tx) = ready.take() {
                        let _ = tx.send(port);
                    }
                }
            }
        });
    }
    let outcome = tokio::select! {
        p = tokio::time::timeout(READY_LIMIT, ready_rx) => match p {
            Ok(Ok(port)) => Ok(port),
            // Standard output closed without the line: kubectl ended.
            Ok(Err(_)) => Err(None),
            Err(_) => Err(Some(true)),
        },
        _ = child.wait() => Err(None),
    };
    match outcome {
        Ok(port) => {
            if let Some((message, reason)) = port_taken("kubectl", port) {
                group.kill();
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
                return Err(StartFailure { message, reason: reason.into() });
            }
            Ok((Running { child, group, stderr }, port))
        }
        Err(timed_out) => {
            group.kill();
            let _ = child.start_kill();
            let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await.ok().and_then(Result::ok);
            // The reader of standard error may still be copying the last bytes.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let text = stderr.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let out = LocalOutput { exit_code: if timed_out.is_some() { None } else { status.and_then(|s| s.code()) }, stderr: text, timed_out: timed_out.is_some(), ..LocalOutput::default() };
            let t = trouble_of(&out, true).unwrap_or(Trouble::Failed("kubectl ended without forwarding a port".into()));
            Err(failure(&t))
        }
    }
}

/// The local port of `Forwarding from 127.0.0.1:43567 -> 80`; `None` for any other line (also `[::1]`, which is not asked for).
pub fn forwarding_port(line: &str) -> Option<u16> {
    let rest = line.trim().strip_prefix("Forwarding from 127.0.0.1:")?;
    let (port, tail) = rest.split_once(' ')?;
    tail.trim_start().starts_with("->").then_some(())?;
    port.parse().ok().filter(|p| *p != 0)
}

/// Ends `kubectl` with what it started (a credential plugin) and waits for its end.
async fn kill(running: &mut Running) {
    running.group.kill();
    let _ = running.child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(5), running.child.wait()).await;
}

/// Waits for the end of `kubectl` or for the close; starts it again after an end of its own (see the module).
async fn supervise(shared: Arc<Shared>, mut running: Running, program: LocalProgram, restart_args: Vec<String>, mut close: watch::Receiver<Option<String>>, rec: Recorder) {
    let mut restarts: Vec<Instant> = Vec::new();
    let reason = loop {
        let closed = tokio::select! {
            _ = running.child.wait() => None,
            c = close.wait_for(Option::is_some) => Some(c.ok().and_then(|r| r.clone()).unwrap_or_else(|| "closed".into())),
        };
        if let Some(why) = closed {
            kill(&mut running).await;
            break why;
        }
        running.group.kill();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let text = running.stderr.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let code = running.child.try_wait().ok().flatten().and_then(|s| s.code());
        let died = trouble_of(&LocalOutput { exit_code: Some(code.filter(|c| *c != 0).unwrap_or(1)), stderr: text, ..LocalOutput::default() }, false).map(|t| t.state().to_string()).unwrap_or_else(|| "ended".into());
        restarts.retain(|t| t.elapsed() < RESTART_WINDOW);
        if restarts.len() >= RESTARTS {
            break format!("kubectl port-forward ended {} times within {} s ({died})", RESTARTS + 1, RESTART_WINDOW.as_secs());
        }
        restarts.push(Instant::now());
        rec.record(FORWARD_RESTARTED, json!({"local_port": shared.local_port, "reason": died, "restarts": restarts.len()}));
        // A close that came while kubectl was down wins over the restart.
        if close.borrow().is_some() {
            break close.borrow().clone().unwrap_or_default();
        }
        match start(&program, &restart_args).await {
            Ok((r, _)) => running = r,
            Err(f) => break format!("kubectl port-forward ended ({died}) and could not be started again ({}): {}", f.reason, f.message),
        }
    };
    rec.record(FORWARD_CLOSED, json!({"local_port": shared.local_port, "reason": reason, "restarts": restarts.len()}));
    let _ = shared.ended.send(Some(reason));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ready_line() {
        assert_eq!(forwarding_port("Forwarding from 127.0.0.1:43567 -> 80"), Some(43567));
        assert_eq!(forwarding_port("Forwarding from 127.0.0.1:43567 -> 8080\n"), Some(43567));
        assert_eq!(forwarding_port("Forwarding from [::1]:43567 -> 80"), None);
        assert_eq!(forwarding_port("Handling connection for 43567"), None);
        assert_eq!(forwarding_port("Forwarding from 127.0.0.1:0 -> 80"), None);
    }

    #[test]
    fn a_request_holds_only_kubernetes_names() {
        let ok = ForwardRequest { context: "k3s-demo".into(), kubeconfig: None, namespace: "shop".into(), target: ForwardTarget::Service("grafana".into()), port: 3000, session: "ai-grafana".into() };
        assert!(ok.check().is_ok());
        assert_eq!(ok.remote(), "shop/service/grafana:3000");
        for bad in [
            ForwardRequest { context: "--kubeconfig=/x".into(), ..ok.clone() },
            ForwardRequest { context: String::new(), ..ok.clone() },
            ForwardRequest { namespace: "-n".into(), ..ok.clone() },
            ForwardRequest { namespace: "Shop".into(), ..ok.clone() },
            ForwardRequest { target: ForwardTarget::Pod("--address=0.0.0.0".into()), ..ok.clone() },
            ForwardRequest { port: 0, ..ok.clone() },
            ForwardRequest { kubeconfig: Some("-x".into()), ..ok.clone() },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }
}

/// On Windows the CLI's whole process tree ends with the forward (job-vesg); see [`crate::tree::stand_in`].
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_the_cli_started_ends_with_the_forward() {
        crate::tree::stand_in::check(
            "Forwarding from 127.0.0.1:{port} -> 80",
            |program, _| async move { start(&program, &[]).await.ok().map(|(r, _)| r) },
            |mut r| async move { kill(&mut r).await },
        )
        .await;
    }
}
