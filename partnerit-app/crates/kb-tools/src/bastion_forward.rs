//! Azure Bastion native-client tunnels run and supervised by the core (job-jh8v): the way a web session reaches a panel on
//! a private Azure virtual machine (no public address), as a person does with `az network bastion tunnel` in a terminal.
//! The web tools ask for it through the services (`partnerit-services`, `web_bastion.rs`); an agent never runs
//! `az network bastion tunnel` in its own shell. The counterpart of [`crate::iap_forward`] for Azure, with the same shape
//! on purpose: what differs is the command, the readiness line and the classification of a failure.
//!
//! # The rules of a subscription are those of PartnerIT's `az` commands
//!
//! - Only a subscription of this core that is linked to an account record of the registry is used (the `azure` bindings
//!   of [`KnowledgeLayer::linked_profiles`], whose profile is the subscription id, job-n7uc). An unlinked one is refused
//!   with what to do (link it with `kb_add_cloud_account`, or ask the user); nothing runs.
//! - The virtual machine must be in that subscription. Deliberately narrower than Azure, where a Bastion host reaches
//!   machines in peered networks of other subscriptions: the workspace question, the audit records and the knowledge base
//!   all name one account record, and a target in another subscription would reach an account nobody linked.
//! - A subscription whose account is not certain (`moved`, `ambiguous`) is refused, as for a collection.
//! - A subscription outside the agent's workspace is asked about through the workspace gate
//!   ([`partnerit_tool_common::workspace::WorkspaceGate::records`], protocol `cloud`). The person's own session asks
//!   nobody.
//! - An expired login is a refusal with the person's command (`az login`, with `--tenant` once known,
//!   [`crate::azure::login_command`]); PartnerIT never starts it. A missing `az` is `tool_missing`, and so is a missing
//!   `bastion` extension, with the person's install command: PartnerIT never installs an extension (its `az` runs with
//!   `AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no`, [`partnerit_kb::azure::AZURE_ENV`]).
//!
//! # The process
//!
//! `az network bastion tunnel --name <bastion> --resource-group <group> --target-resource-id <VM id> --resource-port
//! <port> --port <local port> --subscription <id>`: no shell, no standard input, the core's environment without its own
//! `PARTNERIT_*` settings plus the fixed variables of PartnerIT's `az`, the program's own process group (Unix) or job
//! object without a console window (Windows; `az.cmd` starts `cmd` and python), as [`crate::iap_forward`] starts `gcloud`. One variable differs: `AZURE_CORE_ONLY_SHOW_ERRORS`
//! is `false` for this command, because its readiness lines are warnings that the setting would suppress (knack's
//! `CLILogging`, read in the azure-cli 2.94.1 container on 2026-12-22: with `only_show_errors` the level is ERROR, and
//! the console handler is a `logging.StreamHandler`, which writes to standard error).
//!
//! Sources of the command, read on 2026-12-22:
//! - the reference of `az network bastion tunnel`
//!   (https://learn.microsoft.com/en-us/cli/azure/network/bastion?view=azure-cli-latest): `--port` (local) and
//!   `--resource-port` are required, the command belongs to the `bastion` extension;
//! - "Connect to a VM using Bastion and a native client" (https://learn.microsoft.com/en-us/azure/bastion/connect-vm-native-client-linux):
//!   "Connections via native client require the Bastion Standard SKU or higher", the install command
//!   `az extension add --name bastion`;
//! - the extension's source (https://github.com/Azure/azure-cli-extensions, `src/bastion/azext_bastion/custom.py` and
//!   `tunnel.py`): `create_bastion_tunnel` reads the Bastion host first and refuses with "Bastion Host SKU must be Standard
//!   or Premium and Native Client must be enabled." (so Basic and Developer are refused); then it logs the warnings
//!   "Opening tunnel on port: <n>" and "Tunnel is ready, connect on port <n>"; the tunnel server binds an IPv4 socket to
//!   `localhost`; the access token for the tunnel is fetched per connection.
//! - `--target-ip-address` is not offered: the extension allows it only on a Bastion host with IP-based connection and only
//!   for the ports 22 and 3389 ("Custom ports are not allowed. Allowed ports for Tunnel with IP connect is 22, 3389."), so
//!   it never reaches a web panel.
//! - The `ssh` extension is not needed: custom.py checks it only for `az network bastion ssh`.
//! - The text of a missing extension was seen in the azure-cli 2.94.1 container (no extension, dynamic install off, no
//!   network): `ERROR: 'bastion' is misspelled or not recognized by the system.`, exit code 2.
//!
//! The local port is chosen by the core (a free port at the start), so a restart uses the same one and the web session's
//! route stays right. The forward is ready when az logs `Tunnel is ready, connect on port`; both standard output and
//! standard error are watched for it, as for gcloud. The extension logs it right after starting the thread that calls
//! `listen`, so the core waits [`SETTLE`] after the line before it reports the forward open. Standard output is read to
//! its end and never kept. Standard error is kept only to classify a failure (only fixed sentences of PartnerIT reach a
//! message, never az's text: it names the account and object ids) and is never recorded.
//!
//! What fails only once a connection is made (a VM that does not answer on the port, a network security group that
//! refuses the Bastion's subnet, a token the Bastion refuses) is logged by the extension at the info level, which
//! PartnerIT's `az` does not print: the forward stays open and the page fails to load, as it would for a person.
//!
//! The local end is a TCP port, which every local user of the core's computer could connect to while it is open: the
//! extension offers nothing else. Said in the README.
//! Another account could also listen on it itself while the tool does not yet, or not any more: see [`crate::kube_forward`]
//! for the check (`port_taken`).
//!
//! When az ends on its own (the network dropped), the core starts it again on the same local port, at most [`RESTARTS`]
//! times in [`RESTART_WINDOW`]; after that, or when the restart fails, the forward ends and the web session ends with it.
//! [`BastionForward::close`] ends it with the session: a termination signal first, and a kill after [`crate::ssm_forward::TERM_GRACE`], as
//! for IAP (on Windows everything `az.cmd` started is ended at once, [`crate::tree::end`]).
//!
//! # Audit records
//!
//! Each names the conversation (none for the person's session), the user and the account record of the subscription
//! (`host_id`):
//! - `bastion_forward_opened` {session, subscription, bastion, resource_group, target, port, local_port, command, by};
//! - `bastion_forward_failed` {session, subscription, bastion, resource_group, target, port, command, by, reason}
//!   (nothing was opened);
//! - `bastion_forward_restarted` {session, subscription, local_port, reason, restarts};
//! - `bastion_forward_closed` {session, subscription, local_port, reason, restarts}.
//!
//! `command` is the exact command line ([`crate::local::shown_command`]): names, a resource id and ports, never a
//! credential. `reason` is a state (`login_expired`, `tool_missing`, `extension_missing`, `bastion_no_native_client`, ...)
//! or a sentence of PartnerIT's; never the output of az.

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use partnerit_audit::{Context, Event};
use partnerit_kb::azure as azure_kb;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{oneshot, watch};

use crate::aws::LinkedProfile;
use crate::azure::{azure_message, azure_trouble_of, login_command};
use crate::collect::Refusal;
use crate::kube::Trouble;
use crate::kube_forward::{port_taken, ForwardBy, PORT_TAKEN_ADVICE};
use crate::layer::KnowledgeLayer;
use crate::local::{shown_command, LocalOutput, LocalProgram};
use crate::reader::{CLOUD, OUTSIDE};
use crate::tree::{self, end, Group};

pub const BASTION_OPENED: &str = "bastion_forward_opened";
pub const BASTION_FAILED: &str = "bastion_forward_failed";
pub const BASTION_RESTARTED: &str = "bastion_forward_restarted";
pub const BASTION_CLOSED: &str = "bastion_forward_closed";

/// How long az may take to log that the tunnel is ready: the start of the CLI and the read of the Bastion host included.
pub const READY_LIMIT: Duration = Duration::from_secs(45);
/// How long the core waits after the ready line before the forward counts as open (see the module).
pub const SETTLE: Duration = Duration::from_millis(300);
/// How many times a forward that ended on its own is started again within [`RESTART_WINDOW`].
pub const RESTARTS: usize = 3;
pub const RESTART_WINDOW: Duration = Duration::from_secs(120);
/// Most bytes of standard error kept for the classification of a failure.
const MAX_STDERR: usize = 16 * 1024;

/// What az logs once the tunnel listens (see the module for the source).
const READY_LINE: &str = "Tunnel is ready, connect on port";

/// What the person runs to install the extension the command comes from.
pub const EXTENSION_INSTALL: &str = "az extension add --name bastion";

/// A forward someone asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BastionRequest {
    /// The id of a linked Azure subscription of this core: the Bastion host's, and the virtual machine's.
    pub subscription: String,
    /// The name of the Bastion host.
    pub bastion: String,
    /// The resource group of the Bastion host.
    pub resource_group: String,
    /// The resource id of the virtual machine.
    pub target: String,
    /// The port on the virtual machine.
    pub port: u16,
    /// The web session's name: the forward is shown and recorded with it.
    pub session: String,
}

impl BastionRequest {
    /// The virtual machine's subscription, group and name, when `target` is the id of one.
    fn vm(&self) -> Option<(String, String, String)> {
        azure_kb::vm_resource_id(&self.target)
    }

    /// `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`, as the knowledge base records the way in.
    pub fn remote(&self) -> String {
        let (group, name) = self.vm().map(|(_, g, n)| (g, n)).unwrap_or_default();
        format!("{}/{}/{}/{}:{}", self.resource_group, self.bastion, group, name, self.port)
    }

    /// Nothing in the request reaches az as an option, and the virtual machine is in the subscription. `Err` with the
    /// reason.
    pub fn check(&self) -> Result<(), String> {
        if !azure_kb::uuid(&self.subscription) {
            return Err(format!("`subscription` {:?} is not the id of an Azure subscription (a UUID in lower case)", self.subscription));
        }
        if !azure_kb::bastion_name(&self.bastion) {
            return Err(format!("`bastion` {:?} is not the name of an Azure Bastion host", self.bastion));
        }
        if !azure_kb::resource_group_name(&self.resource_group) {
            return Err(format!("`resource_group` {:?} is not the name of a resource group", self.resource_group));
        }
        let Some((sub, _, _)) = self.vm() else {
            return Err(format!("`target` {:?} is not the resource id of a virtual machine (/subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.Compute/virtualMachines/<name>)", self.target));
        };
        if sub != self.subscription {
            return Err(format!("the virtual machine of `target` is in the subscription {sub}, not in {}: PartnerIT forwards only to a virtual machine of the linked subscription the Bastion host is in", self.subscription));
        }
        if self.port == 0 {
            return Err("`port` 0 is not a port to forward to".into());
        }
        Ok(())
    }

    /// The target as az gets it: the resource id rebuilt from its parts, so its form is always the same.
    fn target_id(&self) -> String {
        let (sub, group, name) = self.vm().unwrap_or_default();
        azure_kb::vm_id_of(&sub, &group, &name)
    }
}

/// What every record of one forward names.
#[derive(Clone)]
struct Recorder {
    layer: Arc<KnowledgeLayer>,
    ctx: Context,
    session: String,
    subscription: String,
}

impl Recorder {
    fn record(&self, kind: &str, mut data: Value) {
        data["session"] = json!(self.session);
        data["subscription"] = json!(self.subscription);
        let _ = self.layer.audit.append(&self.ctx, Event::Unknown { kind: kind.into(), data });
    }
}

/// One Azure Bastion tunnel the core runs.
#[derive(Clone)]
pub struct BastionForward(Arc<Shared>, #[allow(dead_code)] Arc<crate::local::CloseOnDrop>);

struct Shared {
    local_port: u16,
    subscription: String,
    record: String,
    remote: String,
    ended: watch::Sender<Option<String>>,
    close: watch::Sender<Option<String>>,
}

impl BastionForward {
    /// The TCP port on 127.0.0.1 the forward listens on.
    pub fn local_port(&self) -> u16 {
        self.0.local_port
    }
    /// The subscription it runs in.
    pub fn subscription(&self) -> &str {
        &self.0.subscription
    }
    /// The account record the subscription is linked to.
    pub fn record(&self) -> &str {
        &self.0.record
    }
    /// `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`.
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
    /// Ends it (safe to call twice: the first reason is recorded) and waits until az has ended.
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

/// A started az.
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

/// What the output of a start says about its failure. `first`: nothing of this forward has run yet, so an az still
/// silent at its time limit waits for a person. `login_command`: what the person runs after an expired login. Only fixed
/// sentences are kept (see the module).
pub fn classify(out: &LocalOutput, first: bool, req: &BastionRequest, login_command: Option<&str>) -> StartFailure {
    let err = &out.stderr;
    let f = |code: &'static str, reason: &str, message: String| StartFailure { code, reason: reason.into(), message };
    // The extension first: without it az knows no `bastion` group (the text seen in the azure-cli container), or, with
    // another setting of dynamic install, names the extension it needs.
    if (err.contains("misspelled or not recognized by the system") && (err.contains("'bastion'") || err.contains("'tunnel'"))) || err.contains("requires the extension bastion") {
        return f("tool_missing", "extension_missing", format!("the az extension bastion, which az network bastion tunnel comes from, is not installed on this core; the person installs it with: {EXTENSION_INSTALL}. PartnerIT never installs an extension"));
    }
    // The extension's own refusal of the Bastion host (custom.py, `create_bastion_tunnel`).
    if err.contains("Native Client must be enabled") || err.contains("SKU must be Standard or Premium") {
        return f(
            "forward_failed",
            "bastion_no_native_client",
            format!(
                "the Bastion host {} in the resource group {} does not allow native-client tunnels: it needs the Standard or Premium SKU with native client support (tunneling) turned on, and the Basic and Developer SKUs have no tunnels; a person with rights on the Bastion host changes it",
                req.bastion, req.resource_group
            ),
        );
    }
    if err.contains("Defined port is currently unavailable") {
        return f("forward_failed", "port_taken", "the local port the core chose was taken before az could listen on it".into());
    }
    if err.contains("Please enter a valid resource ID") {
        return f("forward_failed", "bad_target", format!("az does not take {} as the resource id of a virtual machine", req.target_id()));
    }
    match azure_trouble_of(out, first) {
        None => f("forward_failed", "ended", "az network bastion tunnel ended without forwarding a port".into()),
        Some(Trouble::ToolMissing) => f("tool_missing", "tool_missing", azure_message(&Trouble::ToolMissing, &req.subscription, login_command)),
        Some(t @ Trouble::LoginExpired) => f("login_expired", "login_expired", azure_message(&t, &req.subscription, login_command)),
        Some(Trouble::NotReadable) => f(
            "forward_failed",
            "bastion_not_allowed",
            format!("the login of the subscription {} may not read the Bastion host {} or connect through it; a person with rights on the subscription grants it", req.subscription, req.bastion),
        ),
        Some(Trouble::NotFound) => f("forward_failed", "not_found", format!("Azure does not know the Bastion host {} in the resource group {} of the subscription {}", req.bastion, req.resource_group, req.subscription)),
        Some(t) => f("forward_failed", t.state(), azure_message(&t, &req.subscription, login_command)),
    }
}

/// A free TCP port on 127.0.0.1 now.
fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

impl KnowledgeLayer {
    /// Opens an Azure Bastion tunnel for a web session (see the module). `Err` when nothing runs: the refusal's code is
    /// `usage`, `unavailable`, `unknown_subscription`, `not_linked`, `subscription_unusable`, `outside_workspace`,
    /// `login_expired`, `tool_missing` or `forward_failed`, and its message is for the agent (or the person).
    pub async fn open_bastion_forward(self: &Arc<Self>, by: ForwardBy<'_>, req: &BastionRequest) -> Result<BastionForward, Refusal> {
        req.check().map_err(|why| Refusal::new("usage", format!("{why}. Nothing was opened.")))?;
        let Some(setup) = self.azure_setup().cloned() else {
            return Err(Refusal::new("unavailable", "This core has no access to the Azure CLI's profile, so no Azure Bastion tunnel can be opened. Nothing was opened. Tell the user."));
        };
        // A profile file that changed since the last discovery is read first, so a subscription the person just added is known.
        if self.azure_files_changed() {
            self.discover_profiles(crate::kube::Asker::Core).await;
        }
        let linked = self.bastion_subscription(req)?;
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
        let rec = Recorder { layer: self.clone(), ctx, session: req.session.clone(), subscription: req.subscription.clone() };
        let local_port = free_port().map_err(|e| Refusal::new("forward_failed", format!("No free local port for the forward: {}. Nothing was opened. Tell the user.", e.kind())))?;
        let target = req.target_id();
        let args = vec![
            "network".to_string(),
            "bastion".into(),
            "tunnel".into(),
            "--name".into(),
            req.bastion.clone(),
            "--resource-group".into(),
            req.resource_group.clone(),
            "--target-resource-id".into(),
            target.clone(),
            "--resource-port".into(),
            req.port.to_string(),
            "--port".into(),
            local_port.to_string(),
            "--subscription".into(),
            req.subscription.clone(),
        ];
        // The shown name is `az` also on Windows, where the program is `az.cmd`, as the other az records show it.
        let command = shown_command("az", &args);
        let data = || json!({"bastion": req.bastion, "resource_group": req.resource_group, "target": target, "port": req.port, "command": command, "by": by.name()});
        let login = login_command(self.subscription_tenant(&req.subscription).as_deref(), linked.login.as_deref());
        let running = match start(&setup.program, &args, local_port, req, login.as_deref(), true).await {
            Ok(r) => r,
            Err(f) => {
                let mut d = data();
                d["reason"] = json!(f.reason);
                rec.record(BASTION_FAILED, d);
                let advice = match f.code {
                    "login_expired" => " Ask the user to log in; do not run az login or any other login yourself.",
                    "tool_missing" if f.reason == "extension_missing" => " Tell the user; do not install the extension yourself.",
                    "tool_missing" => " Tell the user.",
                    _ => match f.reason.as_str() {
                        "bastion_no_native_client" | "bastion_not_allowed" => " Tell the user; do not change the Bastion host, roles or network rules, and do not start az network bastion tunnel yourself.",
                        "port_taken" => PORT_TAKEN_ADVICE,
                        "needs_person" | "unreachable" => " Ask the user; do not start az network bastion tunnel yourself.",
                        _ => " Check the subscription, the Bastion host, its resource group, the virtual machine and the port, or ask the user. Do not start az network bastion tunnel yourself.",
                    },
                };
                return Err(Refusal::new(f.code, format!("az network bastion tunnel to {} in the subscription {} did not start: {}. Nothing was opened.{advice}", req.remote(), req.subscription, f.message)));
            }
        };
        let mut d = data();
        d["local_port"] = json!(local_port);
        rec.record(BASTION_OPENED, d);
        let (ended, _) = watch::channel(None);
        let (close, close_rx) = watch::channel(None);
        let shared = Arc::new(Shared { local_port, subscription: req.subscription.clone(), record: linked.record.clone(), remote: req.remote(), ended, close });
        tokio::spawn(supervise(shared.clone(), running, setup.program.clone(), args, req.clone(), login, close_rx, rec));
        Ok(BastionForward(shared.clone(), Arc::new(crate::local::CloseOnDrop(shared.close.clone()))))
    }

    /// The linked binding of the subscription a request names (see the module).
    fn bastion_subscription(&self, req: &BastionRequest) -> Result<LinkedProfile, Refusal> {
        let name = crate::targets::name(&req.subscription);
        // Only `azure` bindings: an AWS profile or a Google Cloud project could carry the same text.
        let linked: Vec<LinkedProfile> = self.linked_profiles().into_iter().filter(|l| l.provider == "azure" && l.profile == req.subscription).collect();
        let Some(l) = linked.iter().find(|l| l.state.as_deref() == Some("ok")).or(linked.first()).cloned() else {
            let known = self.profiles().profiles.iter().any(|p| p.provider == "azure" && p.profile == req.subscription);
            return Err(if known {
                Refusal::new("not_linked", format!("The Azure subscription {name} is not linked to an account of PartnerIT's registry, so the core does not forward into it. Nothing was opened. Link it with kb_add_cloud_account (provider azure) when your work needs that subscription, or ask the user."))
            } else {
                Refusal::new("unknown_subscription", format!("The Azure CLI's profile on this core names no subscription {name}. Nothing was opened. kb_targets lists the Azure subscriptions of this core and the accounts they reach; ask the user when the subscription you need is not there. Do not log in or add one."))
            });
        };
        if matches!(l.state.as_deref(), Some("moved" | "ambiguous")) {
            return Err(Refusal::new("subscription_unusable", format!("The Azure subscription {name} now reaches another account record than the one it is linked to, or its account is not certain. Nothing was opened. Do not use this subscription; ask the user.")));
        }
        Ok(l)
    }
}

/// Starts az and waits for its ready line.
async fn start(program: &LocalProgram, args: &[String], local_port: u16, req: &BastionRequest, login: Option<&str>, first: bool) -> Result<Running, StartFailure> {
    let mut cmd = tokio::process::Command::new(&program.program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    for (k, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("PARTNERIT_")) {
        cmd.env_remove(k);
    }
    cmd.envs(program.env.iter().map(|(k, v)| (k, v)));
    // The readiness lines are warnings (see the module): PartnerIT's other az commands hide warnings, this one must not.
    cmd.env("AZURE_CORE_ONLY_SHOW_ERRORS", "false");
    if let Some(d) = program.directory.as_ref().filter(|d| d.is_dir()) {
        cmd.current_dir(d);
    }
    let (mut child, mut group) = tree::spawn(&mut cmd).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => StartFailure { code: "tool_missing", reason: "tool_missing".into(), message: azure_message(&Trouble::ToolMissing, &req.subscription, login) },
        k => StartFailure { code: "forward_failed", reason: "start_failed".into(), message: format!("az could not be started: {k}") },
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
            // Both streams closed without the line: az ended.
            Ok(Err(_)) => Err(false),
            Err(_) => Err(true),
        },
        _ = child.wait() => Err(false),
    };
    match outcome {
        Ok(()) => {
            // The line comes just before the extension's thread listens (see the module).
            tokio::time::sleep(SETTLE).await;
            if let Ok(Some(_)) = child.try_wait() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let text = stderr.lock().unwrap_or_else(|p| p.into_inner()).clone();
                group.kill();
                return Err(classify(&LocalOutput { exit_code: Some(1), stderr: text, ..LocalOutput::default() }, first, req, login));
            }
            if let Some((message, reason)) = port_taken("az", local_port) {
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
            // An az that ended with 0 but never listened is still a failure.
            let code = if timed_out { None } else { Some(status.and_then(|s| s.code()).filter(|c| *c != 0).unwrap_or(1)) };
            let out = LocalOutput { exit_code: code, stderr: text, timed_out, ..LocalOutput::default() };
            Err(classify(&out, first, req, login))
        }
    }
}

/// Waits for the end of az or for the close; starts it again after an end of its own (see the module).
#[allow(clippy::too_many_arguments)]
async fn supervise(shared: Arc<Shared>, mut running: Running, program: LocalProgram, args: Vec<String>, req: BastionRequest, login: Option<String>, mut close: watch::Receiver<Option<String>>, rec: Recorder) {
    let mut restarts: Vec<Instant> = Vec::new();
    let reason = loop {
        let closed = tokio::select! {
            _ = running.child.wait() => None,
            c = close.wait_for(Option::is_some) => Some(c.ok().and_then(|r| r.clone()).unwrap_or_else(|| "closed".into())),
        };
        if let Some(why) = closed {
            // A termination signal lets az close its connections to the Bastion host; then the kill.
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
            break format!("az network bastion tunnel ended {} times within {} s ({died})", RESTARTS + 1, RESTART_WINDOW.as_secs());
        }
        restarts.push(Instant::now());
        rec.record(BASTION_RESTARTED, json!({"local_port": shared.local_port, "reason": died, "restarts": restarts.len()}));
        // A close that came while az was down wins over the restart.
        if close.borrow().is_some() {
            break close.borrow().clone().unwrap_or_default();
        }
        match start(&program, &args, shared.local_port, &req, login.as_deref(), false).await {
            Ok(r) => running = r,
            Err(f) => break format!("az network bastion tunnel ended ({died}) and could not be started again ({}): {}", f.reason, f.message),
        }
    };
    rec.record(BASTION_CLOSED, json!({"local_port": shared.local_port, "reason": reason, "restarts": restarts.len()}));
    let _ = shared.ended.send(Some(reason));
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUB: &str = "11111111-2222-4333-8444-555555555555";

    fn ok() -> BastionRequest {
        BastionRequest {
            subscription: SUB.into(),
            bastion: "bastion-1".into(),
            resource_group: "rg-net".into(),
            target: format!("/subscriptions/{SUB}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1"),
            port: 3000,
            session: "ai-panel".into(),
        }
    }

    #[test]
    fn a_request_holds_only_names_an_id_and_ports() {
        let r = ok();
        assert!(r.check().is_ok());
        assert_eq!(r.remote(), "rg-net/bastion-1/rg-apps/grafana-1:3000");
        let lower = BastionRequest { target: r.target.to_lowercase(), ..ok() };
        assert_eq!(lower.target_id(), r.target, "the id az gets has one form");
        for bad in [
            BastionRequest { subscription: "--debug".into(), ..ok() },
            BastionRequest { subscription: "AAAAAAAA-2222-4333-8444-555555555555".into(), ..ok() },
            BastionRequest { bastion: "-n".into(), ..ok() },
            BastionRequest { bastion: "b-".into(), ..ok() },
            BastionRequest { resource_group: "--resource-group=x".into(), ..ok() },
            BastionRequest { target: "grafana-1".into(), ..ok() },
            BastionRequest { target: "/subscriptions/11111111-2222-4333-8444-666666666666/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1".into(), ..ok() },
            BastionRequest { target: format!("/subscriptions/{SUB}/resourceGroups/rg-apps/providers/Microsoft.Network/networkInterfaces/nic-1"), ..ok() },
            BastionRequest { port: 0, ..ok() },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn failures_are_fixed_sentences() {
        let out = |text: &str| LocalOutput { exit_code: Some(1), stderr: text.into(), ..LocalOutput::default() };
        let r = ok();
        let f = classify(&LocalOutput { exit_code: Some(2), stderr: "ERROR: 'bastion' is misspelled or not recognized by the system.\n\nhttps://aka.ms/cli_ref\nRead more about the command in reference docs\n".into(), ..LocalOutput::default() }, true, &r, Some("az login"));
        assert_eq!((f.code, f.reason.as_str()), ("tool_missing", "extension_missing"));
        assert!(f.message.contains("az extension add --name bastion") && f.message.contains("never installs"), "{f:?}");
        let f = classify(&out("ERROR: Bastion Host SKU must be Standard or Premium and Native Client must be enabled.\n"), true, &r, Some("az login"));
        assert_eq!((f.code, f.reason.as_str()), ("forward_failed", "bastion_no_native_client"));
        assert!(f.message.contains("Standard or Premium") && f.message.contains("bastion-1") && f.message.contains("Developer"), "{f:?}");
        let f = classify(&out("ERROR: AADSTS70043: The refresh token has expired or is invalid. The token was issued for alice@example.test.\n"), true, &r, Some("az login --tenant aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"));
        assert_eq!((f.code, f.reason.as_str()), ("login_expired", "login_expired"));
        assert!(f.message.contains("az login --tenant") && !f.message.contains("alice"), "{f:?}");
        let f = classify(&out("ERROR: (ResourceNotFound) The Resource 'Microsoft.Network/bastionHosts/bastion-1' under resource group 'rg-net' was not found.\n"), true, &r, None);
        assert_eq!(f.reason, "not_found");
        let f = classify(&out("ERROR: (AuthorizationFailed) The client 'alice@example.test' with object id '0000' does not have authorization to perform action 'Microsoft.Network/bastionHosts/read'.\n"), true, &r, None);
        assert!(f.reason == "bastion_not_allowed" && !f.message.contains("alice"), "{f:?}");
        let f = classify(&out("ERROR: Defined port is currently unavailable\n"), true, &r, None);
        assert_eq!(f.reason, "port_taken");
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
        let req = BastionRequest { subscription: "11111111-2222-4333-8444-555555555555".into(), bastion: "bastion-1".into(), resource_group: "rg-net".into(), target: "vm-1".into(), port: 3000, session: "ai-panel".into() };
        let req = &req;
        crate::tree::stand_in::check(
            READY_LINE,
            |program, port| async move { start(&program, &[], port, req, None, true).await.ok() },
            |mut r| async move { end(&mut r.child, &mut r.group).await },
        )
        .await;
    }
}
