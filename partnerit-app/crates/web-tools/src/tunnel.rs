//! The tunnel of a web session (job-vygv): a panel reachable only through an SSH host, as a person reaches it with
//! `ssh -L`. The web tools do not start `ssh` themselves: the application gives the manager an opener
//! ([`WebManager::set_tunnels`](crate::WebManager::set_tunnels)), which the services implement with the SSH layer's
//! `SshManager::open_forward` (a visible terminal of the core, the password window, the host-key evidence, the
//! `ssh_forward_*` audit records), exactly as the VNC tools' `via` does.
//!
//! The same shape as `partnerit-vnc-tools`' `tunnel.rs` on purpose: that trait belongs to the VNC tools, so the web tools
//! keep their own small copy rather than depend on the VNC crate. [`Tunnel`] is not SSH-specific: a `kubectl
//! port-forward` the core runs (job-kps7) and a Session Manager port forward the core runs (job-m9st) are two more
//! implementations, with a TCP local end.

use partnerit_desktop_tools::Fail;
use partnerit_identity::ConversationId;
use partnerit_tool_common::attempt::Attempt;
use crate::responder::ReachedThrough;
use partnerit_web::route::LocalEnd;
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How often a forward of the core's own was started again after its program ended by itself (job-kti1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRestarts {
    /// The restarts within `window_secs` when the last one began: 1 to `limit`.
    pub count: u32,
    /// So many are made within `window_secs`; the next end is final.
    pub limit: u32,
    pub window_secs: u64,
    /// Why the program had ended before the last restart, a code of its `*_forward_restarted` record.
    pub reason: String,
    pub at_ms: u64,
}

/// Why a tunnel could not be opened, or ended on its own (job-kti1): codes, no sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelEnd {
    /// It never opened; else it was open and ended.
    pub failed: bool,
    /// Ended: `restarts_exhausted`, `restart_failed` or `ended`. Failed: the code of the `*_forward_failed` record, else the
    /// failure's kind.
    pub code: String,
    /// Ended: the code of why the forward's program could not be started again (`restart_failed`), else of why it ended the
    /// last time; when it is known.
    pub cause: Option<String>,
    pub at_ms: u64,
}

/// The field of a tunnel opener's `Fail` that has the failure's code when it is finer than its kind. The manager takes it
/// for the session's row; the agent does not get it.
pub const FAILURE_CODE: &str = "tunnel_failure";

/// One open tunnel to a `host:port` as its far side sees it.
pub trait Tunnel: Send + Sync {
    /// The local end the session's connections to the tunnelled origin go to.
    fn local_end(&self) -> LocalEnd;
    /// What kind of tunnel it is: `ssh` (an SSH forward), `kubernetes` (a `kubectl port-forward` the core runs, job-kps7)
    /// `aws_ssm` (a Session Manager port forward the core runs, job-m9st), `gcp_iap` (an IAP TCP forward the core runs,
    /// job-3ie8) or `azure_bastion` (an Azure Bastion tunnel the core runs, job-jh8v).
    fn kind(&self) -> &'static str;
    /// What it goes through: `account@host:port` of the SSH end; the context's name for `kubernetes`; the AWS profile's
    /// name for `aws_ssm`; the Google Cloud project's id for `gcp_iap`; the Azure subscription's id for `azure_bastion`.
    fn through(&self) -> String;
    /// `host:port` as seen from the far side; `<namespace>/<service|pod>/<name>:<port>` for `kubernetes`;
    /// `<instance>:<port>` or `<instance>/<host>:<port>` for `aws_ssm`; `<zone>/<instance>:<port>` for `gcp_iap`;
    /// `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>` for `azure_bastion`.
    fn remote(&self) -> String;
    /// The registry record the tunnel reaches when the core knows it: the cluster of a `kubernetes` tunnel, the account of
    /// an `aws_ssm` one, the project's account record of a `gcp_iap` one, the subscription's of an `azure_bastion` one.
    fn record(&self) -> Option<String> {
        None
    }
    /// The host-key fingerprints `ssh` accepted (empty for other kinds).
    fn host_fingerprints(&self) -> Vec<String>;
    /// The restarts of a forward of the core's own; `None`: none yet, or a kind that is not started again (`ssh`).
    fn restarts(&self) -> Option<TunnelRestarts> {
        None
    }
    /// [`TunnelEnd::code`] and [`TunnelEnd::cause`] of a tunnel that ended on its own.
    fn end_code(&self) -> (&'static str, Option<String>) {
        ("ended", None)
    }
    /// Why it ended, once it has.
    fn ended(&self) -> Option<String>;
    fn wait_ended(&self) -> BoxFuture<'_, String>;
    fn close<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, ()>;
}

/// Opens SSH tunnels.
pub trait Tunnels: Send + Sync {
    /// A local forward through `ssh_target` (`account@host`, port `ssh_port` or 22) to `remote_host:remote_port` as
    /// seen from the SSH host, in the agent's name. `name` names it (the web session's name, so the sessions panel shows
    /// the two together). The person's cancel of `attempt` ends it.
    fn open<'a>(&'a self, who: &'a ConversationId, ssh_target: &'a str, ssh_port: Option<i64>, remote_host: &'a str, remote_port: u16, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;

    /// [`Tunnels::open`] in the person's name (the person's own web session): its records and its password window name no
    /// conversation.
    fn open_for_person<'a>(&'a self, ssh_target: &'a str, ssh_port: Option<i64>, remote_host: &'a str, remote_port: u16, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;
}

/// Opens `kubectl port-forward` tunnels (job-kps7): the application implements it with the knowledge layer, which knows
/// the contexts of the core, the clusters they are linked to and the workspace rules of a cluster.
pub trait KubeTunnels: Send + Sync {
    /// A forward to `kube` for the agent's session `name`. A context that is not linked, a cluster outside the agent's
    /// workspace the person did not allow, or a `kubectl` that does not start is a `Fail` whose message says what to do.
    fn open<'a>(&'a self, who: &'a ConversationId, kube: &'a WebKube, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;

    /// [`KubeTunnels::open`] for the person's own session; the person's cancel of `attempt` ends it.
    fn open_for_person<'a>(&'a self, kube: &'a WebKube, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;
}

/// Opens Session Manager port forwards (job-m9st): the application implements it with the knowledge layer, which knows
/// the AWS profiles of the core, the accounts they are linked to and the workspace rules of an account.
pub trait SsmTunnels: Send + Sync {
    /// A forward to `ssm` for the agent's session `name`. A profile that is not linked, an account outside the agent's
    /// workspace the person did not allow, an expired login, a missing plugin or a CLI that does not start is a `Fail`
    /// whose message says what to do.
    fn open<'a>(&'a self, who: &'a ConversationId, ssm: &'a WebSsm, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;

    /// [`SsmTunnels::open`] for the person's own session; the person's cancel of `attempt` ends it.
    fn open_for_person<'a>(&'a self, ssm: &'a WebSsm, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;
}

/// Opens IAP TCP forwards (job-3ie8): the application implements it with the knowledge layer, which knows the Google
/// Cloud projects of the core, the accounts they are linked to and the workspace rules of an account.
pub trait IapTunnels: Send + Sync {
    /// A forward to `iap` for the agent's session `name`. A project that is not linked, an account outside the agent's
    /// workspace the person did not allow, an expired login, a missing gcloud, a refused IAP permission, a missing firewall
    /// rule or a gcloud that does not start is a `Fail` whose message says what to do.
    fn open<'a>(&'a self, who: &'a ConversationId, iap: &'a WebIap, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;

    /// [`IapTunnels::open`] for the person's own session; the person's cancel of `attempt` ends it.
    fn open_for_person<'a>(&'a self, iap: &'a WebIap, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;
}

/// Opens Azure Bastion tunnels (job-jh8v): the application implements it with the knowledge layer, which knows the Azure
/// subscriptions of the core, the accounts they are linked to and the workspace rules of an account.
pub trait BastionTunnels: Send + Sync {
    /// A tunnel to `bastion` for the agent's session `name`. A subscription that is not linked, an account outside the
    /// agent's workspace the person did not allow, an expired login, a missing az or bastion extension, a Bastion host
    /// without native-client tunnels or an az that does not start is a `Fail` whose message says what to do.
    fn open<'a>(&'a self, who: &'a ConversationId, bastion: &'a WebBastion, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;

    /// [`BastionTunnels::open`] for the person's own session; the person's cancel of `attempt` ends it.
    fn open_for_person<'a>(&'a self, bastion: &'a WebBastion, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;
}

/// A private Azure virtual machine that a web session reaches through an Azure Bastion native-client tunnel the core runs
/// (`tmux_web_open`'s and `user_web_open`'s `azure_bastion`, job-jh8v).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebBastion {
    /// The id of a linked Azure subscription of the core (the Bastion host's and the virtual machine's).
    pub subscription: String,
    /// The name of the Bastion host.
    pub bastion: String,
    /// The resource group of the Bastion host.
    pub resource_group: String,
    /// The resource id of the virtual machine.
    pub target: String,
    /// The port on the virtual machine.
    pub port: u16,
}

impl WebBastion {
    /// `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`; the whole target when it is not the id of a
    /// virtual machine (the knowledge layer refuses it before anything runs).
    pub fn remote(&self) -> String {
        let parts: Vec<&str> = self.target.split('/').collect();
        let vm = match parts.as_slice() {
            ["", _, _, _, group, _, _, _, name] => format!("{group}/{name}"),
            _ => self.target.clone(),
        };
        format!("{}/{}/{}:{}", self.resource_group, self.bastion, vm, self.port)
    }

    /// From the knowledge base's `azure_bastion` field of a web entry
    /// (`<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`) and a subscription: the VM is in it.
    pub fn from_entry(subscription: &str, entry: &str) -> Option<WebBastion> {
        let (path, port) = entry.rsplit_once(':')?;
        let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
        let parts: Vec<&str> = path.split('/').collect();
        let [group, bastion, vm_group, vm] = parts.as_slice() else { return None };
        if [group, bastion, vm_group, vm].iter().any(|p| p.is_empty()) {
            return None;
        }
        Some(WebBastion {
            subscription: subscription.to_string(),
            bastion: bastion.to_string(),
            resource_group: group.to_string(),
            target: format!("/subscriptions/{subscription}/resourceGroups/{vm_group}/providers/Microsoft.Compute/virtualMachines/{vm}"),
            port,
        })
    }
}

/// A private Compute Engine instance that a web session reaches through an IAP TCP forward the core runs
/// (`tmux_web_open`'s and `user_web_open`'s `gcp_iap`, job-3ie8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebIap {
    /// The id of a linked Google Cloud project of the core.
    pub project: String,
    /// The zone of the instance.
    pub zone: String,
    /// The instance's name.
    pub instance: String,
    /// The port on the instance.
    pub port: u16,
}

impl WebIap {
    /// `<zone>/<instance>:<port>`.
    pub fn remote(&self) -> String {
        format!("{}/{}:{}", self.zone, self.instance, self.port)
    }

    /// From the knowledge base's `gcp_iap` field of a web entry (`<zone>/<instance>:<port>`) and a project.
    pub fn from_entry(project: &str, entry: &str) -> Option<WebIap> {
        let (path, port) = entry.rsplit_once(':')?;
        let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
        let (zone, instance) = path.split_once('/')?;
        (!zone.is_empty() && !instance.is_empty() && !instance.contains('/')).then(|| WebIap { project: project.to_string(), zone: zone.to_string(), instance: instance.to_string(), port })
    }
}

/// A private AWS host that a web session reaches through a Session Manager port forward the core runs
/// (`tmux_web_open`'s and `user_web_open`'s `aws_ssm`, job-m9st): the instance itself, or a host it reaches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebSsm {
    /// The name of a linked AWS profile of the core.
    pub profile: String,
    /// The instance id (`i-...`, or `mi-...` for a managed node) the session runs on.
    pub target: String,
    /// The port on the instance, or on `remote_host`.
    pub port: u16,
    /// A host the instance connects to (an internal load balancer, a database); `None`: the instance itself.
    pub remote_host: Option<String>,
}

impl WebSsm {
    /// `<instance>:<port>` or `<instance>/<host>:<port>`.
    pub fn remote(&self) -> String {
        match &self.remote_host {
            Some(h) => format!("{}/{h}:{}", self.target, self.port),
            None => format!("{}:{}", self.target, self.port),
        }
    }

    /// From the knowledge base's `aws_ssm` field of a web entry (`<instance>:<port>` or `<instance>/<host>:<port>`) and a
    /// profile.
    pub fn from_entry(profile: &str, entry: &str) -> Option<WebSsm> {
        let (path, port) = entry.rsplit_once(':')?;
        let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
        let (target, remote_host) = match path.split_once('/') {
            Some((t, h)) if !h.is_empty() => (t, Some(h.to_string())),
            Some(_) => return None,
            None => (path, None),
        };
        (target.starts_with("i-") || target.starts_with("mi-")).then(|| WebSsm { profile: profile.to_string(), target: target.to_string(), port, remote_host })
    }
}

/// A service or a pod inside a cluster that a web session reaches through a `kubectl port-forward` the core runs
/// (`tmux_web_open`'s and `user_web_open`'s `kubernetes`, job-kps7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebKube {
    /// The name of a linked kubectl context of the core.
    pub context: String,
    /// Its configuration file (`~/.kube/config`), when several files have a context of that name.
    pub kubeconfig: Option<String>,
    pub namespace: String,
    /// The service; exactly one of `service` and `pod`.
    pub service: Option<String>,
    pub pod: Option<String>,
    /// The port of the service or the pod.
    pub port: u16,
}

impl WebKube {
    /// `<namespace>/<service|pod>/<name>:<port>`.
    pub fn remote(&self) -> String {
        let (kind, name) = match (&self.service, &self.pod) {
            (Some(s), _) => ("service", s.as_str()),
            (None, Some(p)) => ("pod", p.as_str()),
            (None, None) => ("service", ""),
        };
        format!("{}/{kind}/{name}:{}", self.namespace, self.port)
    }

    /// From the knowledge base's `kubernetes` field of a web entry (`<namespace>/service/<name>:<port>`) and a context.
    pub fn from_entry(context: &str, entry: &str) -> Option<WebKube> {
        let (path, port) = entry.rsplit_once(':')?;
        let mut parts = path.splitn(3, '/');
        let (namespace, kind, name) = (parts.next()?, parts.next()?, parts.next()?);
        let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
        let mut k = WebKube { context: context.to_string(), namespace: namespace.to_string(), port, ..WebKube::default() };
        match kind {
            "service" => k.service = Some(name.to_string()),
            "pod" => k.pod = Some(name.to_string()),
            _ => return None,
        }
        Some(k)
    }
}

/// How a web session reaches its panel when it is not direct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebThrough {
    /// An SSH tunnel through an SSH host (`via`, job-vygv).
    Ssh(WebVia),
    /// A `kubectl port-forward` the core runs (`kubernetes`, job-kps7).
    Kubernetes(WebKube),
    /// A Session Manager port forward the core runs (`aws_ssm`, job-m9st).
    AwsSsm(WebSsm),
    /// An IAP TCP forward the core runs (`gcp_iap`, job-3ie8).
    GcpIap(WebIap),
    /// An Azure Bastion tunnel the core runs (`azure_bastion`, job-jh8v).
    AzureBastion(WebBastion),
}

impl WebThrough {
    /// The kind, the binding and the remote end of a forward the core runs, as [`Tunnel::kind`], [`Tunnel::through`] and
    /// [`Tunnel::remote`] will name them once it is open; `None` for an SSH tunnel.
    pub(crate) fn core_forward(&self) -> Option<(&'static str, &str, String)> {
        match self {
            WebThrough::Ssh(_) => None,
            WebThrough::Kubernetes(k) => Some(("kubernetes", &k.context, k.remote())),
            WebThrough::AwsSsm(s) => Some(("aws_ssm", &s.profile, s.remote())),
            WebThrough::GcpIap(i) => Some(("gcp_iap", &i.project, i.remote())),
            WebThrough::AzureBastion(b) => Some(("azure_bastion", &b.subscription, b.remote())),
        }
    }

    /// Where it will lead for a page at `host` (as [`partnerit_web::route::url_authority`] gives it) and `port`, as [`Tunnel`]
    /// names it once it is open; `None` when `to` of an SSH tunnel is no destination, which its opener refuses.
    /// The context of a cluster is named with its file when the caller gave one: two files may have a context of one name.
    pub(crate) fn end(&self, host: &str, port: u16) -> Option<ReachedThrough> {
        let (kind, through, remote) = match self {
            WebThrough::Ssh(v) => {
                let (h, p) = forward_destination(v.to.as_deref(), host, port).ok()?;
                ("ssh", v.label(), if h.contains(':') { format!("[{h}]:{p}") } else { format!("{h}:{p}") })
            }
            WebThrough::Kubernetes(WebKube { context, kubeconfig: Some(file), .. }) => ("kubernetes", format!("{context} ({file})"), self.core_forward()?.2),
            _ => self.core_forward().map(|(kind, through, remote)| (kind, through.to_string(), remote))?,
        };
        Some(ReachedThrough { kind, through, remote })
    }

    /// Whether the address of the page names the end of the tunnel: the same host and port, or a name the cloud or the cluster
    /// itself gives to the machine or the service at that port. Everything else is the opener's claim, which nothing proves.
    pub(crate) fn named_by(&self, host: &str, port: u16) -> bool {
        let same = |h: &str, p: u16| p == port && partnerit_web::route::normal_host(h) == host;
        match self {
            WebThrough::Ssh(v) => forward_destination(v.to.as_deref(), host, port).is_ok_and(|(h, p)| same(&h, p)),
            WebThrough::AwsSsm(s) => s.remote_host.as_deref().is_some_and(|h| same(h, s.port)),
            WebThrough::Kubernetes(k) => {
                // `<service>.<namespace>` alone can be a name of the internet too.
                let inside = |name: &str| host.strip_prefix(&format!("{name}.{}.svc", k.namespace)).is_some_and(|rest| rest.is_empty() || rest == ".cluster.local");
                k.port == port && k.service.as_deref().is_some_and(inside)
            }
            WebThrough::GcpIap(i) => i.port == port && [String::new(), format!(".c.{}.internal", i.project), format!(".{}.c.{}.internal", i.zone, i.project)].iter().any(|d| host == format!("{}{d}", i.instance)),
            WebThrough::AzureBastion(b) => {
                let vm = b.target.rsplit('/').next().unwrap_or_default().to_ascii_lowercase();
                b.port == port && (host == vm || host.strip_prefix(&vm).is_some_and(|d| d.starts_with('.') && d.ends_with(".internal.cloudapp.net")))
            }
        }
    }

    /// As the agent's results and the messages name it.
    pub fn label(&self) -> String {
        match self {
            WebThrough::Ssh(v) => format!("the SSH tunnel through {}", v.label()),
            WebThrough::Kubernetes(k) => format!("the kubectl port-forward to {} with the context {:?}", k.remote(), k.context),
            WebThrough::AwsSsm(s) => format!("the Session Manager port forward to {} with the AWS profile {:?}", s.remote(), s.profile),
            WebThrough::GcpIap(i) => format!("the IAP TCP forward to {} in the Google Cloud project {:?}", i.remote(), i.project),
            WebThrough::AzureBastion(b) => format!("the Azure Bastion tunnel to {} in the subscription {:?}", b.remote(), b.subscription),
        }
    }
}

/// The SSH host a web session goes through (`tmux_web_open`'s `via`, `user_web_open`'s `via`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebVia {
    /// `account@host` of the SSH end (a port given as `account@host:port` is moved to `port`).
    pub target: String,
    /// The SSH port (default 22).
    pub port: Option<i64>,
    /// The `host[:port]` the SSH host connects to, as it sees it; default the URL's host and port.
    pub to: Option<String>,
}

impl WebVia {
    /// `account@host[:port]`: a port only after the host (`host:22`, `[v6]:22`); a bare IPv6 address has several colons
    /// and no port. `None` without an account or a host. The same reading as the person's VNC `via`.
    pub fn parse(text: &str) -> Option<WebVia> {
        let v = text.trim();
        let (account, hostport) = v.split_once('@')?;
        if account.is_empty() || hostport.is_empty() {
            return None;
        }
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) if (!h.contains(':') || (h.starts_with('[') && h.ends_with(']'))) && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p.parse::<i64>().ok()?)),
            _ => (hostport, None),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        (!host.is_empty()).then(|| WebVia { target: format!("{account}@{host}"), port, to: None })
    }

    /// `account@host[:port]` as shown and recorded.
    pub fn label(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.target),
            None => self.target.clone(),
        }
    }

    /// The SSH host's name or address.
    pub fn ssh_host(&self) -> &str {
        self.target.rsplit_once('@').map_or(self.target.as_str(), |(_, h)| h)
    }

    /// The SSH account.
    pub fn account(&self) -> Option<&str> {
        self.target.split_once('@').map(|(a, _)| a)
    }
}

/// Where the SSH host connects: `to` when given (`host[:port]`, the port defaulting to the URL's), else the URL's own
/// host and port. `Err` with the reason when `to` is not a host and port.
pub fn forward_destination(to: Option<&str>, url_host: &str, url_port: u16) -> Result<(String, u16), String> {
    let Some(to) = to.map(str::trim).filter(|t| !t.is_empty()) else { return Ok((url_host.to_string(), url_port)) };
    let (host, port) = if let Some(v6) = to.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').ok_or("an IPv6 address in brackets has no closing bracket")?;
        match tail.strip_prefix(':') {
            Some(p) => (h, p.parse::<u16>().map_err(|_| format!("'{p}' is not a port number"))?),
            None if tail.is_empty() => (h, url_port),
            None => return Err("text after the IPv6 address".into()),
        }
    } else {
        match to.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>().map_err(|_| format!("'{p}' is not a port number"))?),
            Some(_) => return Err("an IPv6 address must be written in brackets, as [address]:port".into()),
            None => (to, url_port),
        }
    };
    let ok = !host.is_empty() && !host.starts_with('-') && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if !ok {
        return Err("the host must be a DNS name or an IP address".into());
    }
    if port == 0 {
        return Err("0 is not a port to connect to".into());
    }
    Ok((host.to_ascii_lowercase(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn via_texts() {
        let v = WebVia::parse("tester@bastion.example.test:2222").unwrap();
        assert_eq!((v.target.as_str(), v.port, v.label().as_str(), v.ssh_host(), v.account()), ("tester@bastion.example.test", Some(2222), "tester@bastion.example.test:2222", "bastion.example.test", Some("tester")));
        assert_eq!(WebVia::parse("tester@[2001:db8::5]:22").unwrap().target, "tester@2001:db8::5");
        assert_eq!(WebVia::parse("tester@2001:db8::5").unwrap().port, None);
        assert!(WebVia::parse("@host").is_none() && WebVia::parse("tester@").is_none() && WebVia::parse("host:22").is_none());
    }

    #[test]
    fn kube_entries() {
        let k = WebKube::from_entry("k3s-demo", "shop/service/grafana:3000").unwrap();
        assert_eq!((k.namespace.as_str(), k.service.as_deref(), k.pod.clone(), k.port, k.remote()), ("shop", Some("grafana"), None, 3000, "shop/service/grafana:3000".to_string()));
        assert_eq!(WebKube::from_entry("c", "shop/pod/web-0:80").unwrap().pod.as_deref(), Some("web-0"));
        assert!(WebKube::from_entry("c", "shop/deployment/x:80").is_none() && WebKube::from_entry("c", "shop/service/x").is_none() && WebKube::from_entry("c", "shop/service/x:0").is_none());
    }

    #[test]
    fn bastion_entries() {
        let sub = "11111111-2222-4333-8444-555555555555";
        let b = WebBastion::from_entry(sub, "rg-net/bastion-1/rg-apps/grafana-1:3000").unwrap();
        assert_eq!((b.resource_group.as_str(), b.bastion.as_str(), b.port), ("rg-net", "bastion-1", 3000));
        assert_eq!(b.target, format!("/subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1"));
        assert_eq!(b.remote(), "rg-net/bastion-1/rg-apps/grafana-1:3000", "the entry's text again");
        for bad in ["bastion-1/rg-apps/grafana-1:3000", "rg-net/bastion-1/rg-apps/grafana-1", "rg-net/bastion-1/rg-apps/grafana-1:0", "rg-net//rg-apps/grafana-1:80", "a/b/c/d/e:80"] {
            assert!(WebBastion::from_entry(sub, bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn iap_entries() {
        let i = WebIap::from_entry("shop-prod-123", "europe-west1-b/grafana-1:3000").unwrap();
        assert_eq!((i.project.as_str(), i.zone.as_str(), i.instance.as_str(), i.port, i.remote()), ("shop-prod-123", "europe-west1-b", "grafana-1", 3000, "europe-west1-b/grafana-1:3000".to_string()));
        assert!(WebIap::from_entry("p", "grafana-1:3000").is_none() && WebIap::from_entry("p", "z/:80").is_none() && WebIap::from_entry("p", "z/a:0").is_none() && WebIap::from_entry("p", "z/a/b:80").is_none() && WebIap::from_entry("p", "z/a").is_none());
    }

    #[test]
    fn ssm_entries() {
        let s = WebSsm::from_entry("shop-sso", "i-0123456789abcdef0:8080").unwrap();
        assert_eq!((s.target.as_str(), s.port, s.remote_host.clone(), s.remote()), ("i-0123456789abcdef0", 8080, None, "i-0123456789abcdef0:8080".to_string()));
        let s = WebSsm::from_entry("p", "i-0123456789abcdef0/internal-lb.example.test:443").unwrap();
        assert_eq!((s.remote_host.as_deref(), s.port), (Some("internal-lb.example.test"), 443));
        assert!(WebSsm::from_entry("p", "i-01/:80").is_none() && WebSsm::from_entry("p", "host:80").is_none() && WebSsm::from_entry("p", "i-01:0").is_none() && WebSsm::from_entry("p", "i-01").is_none());
    }

    /// Only a name that says which machine or service answers there is taken without the person.
    #[test]
    fn the_names_that_say_where_a_tunnel_ends() {
        let ssh = |to: Option<&str>| WebThrough::Ssh(WebVia { target: "tester@bastion".into(), port: None, to: to.map(str::to_string) });
        assert!(ssh(None).named_by("panel.example.test", 443) && ssh(Some("Panel.example.test")).named_by("panel.example.test", 443));
        for to in ["localhost:443", "other.example.test:443", "panel.example.test:8443", "a b"] {
            assert!(!ssh(Some(to)).named_by("panel.example.test", 443), "{to}");
        }
        assert_eq!(ssh(Some("localhost:8443")).end("panel.example.test", 443).unwrap().remote, "localhost:8443");
        assert_eq!(ssh(Some("a b")).end("panel.example.test", 443), None);
        let kube = WebThrough::Kubernetes(WebKube { context: "demo".into(), namespace: "shop".into(), service: Some("grafana".into()), port: 3000, ..Default::default() });
        for (host, port, named) in [("grafana.shop", 3000, false), ("grafana.shop.svc.example.test", 3000, false), ("grafana.shop.svc", 3000, true), ("grafana.shop.svc.cluster.local", 3000, true), ("grafana.shop.svc", 80, false), ("grafana.shopping", 3000, false), ("grafana.example.test", 3000, false)] {
            assert_eq!(kube.named_by(host, port), named, "{host}:{port}");
        }
        let of = |file: Option<&str>| WebThrough::Kubernetes(WebKube { context: "demo".into(), kubeconfig: file.map(str::to_string), service: Some("grafana".into()), port: 3000, ..Default::default() }).end("panel.example.test", 3000).unwrap();
        assert!(of(Some("/a")) != of(Some("/b")) && of(Some("/a")) != of(None) && of(None).through == "demo");
        let ssm = |remote: Option<&str>| WebThrough::AwsSsm(WebSsm { profile: "p".into(), target: "i-0123456789abcdef0".into(), port: 443, remote_host: remote.map(str::to_string) });
        assert!(ssm(Some("lb.example.test")).named_by("lb.example.test", 443));
        assert!(!ssm(Some("db.example.test")).named_by("lb.example.test", 443) && !ssm(None).named_by("lb.example.test", 443));
        let iap = WebThrough::GcpIap(WebIap::from_entry("shop-prod", "europe-west1-b/grafana-1:3000").unwrap());
        assert!(iap.named_by("grafana-1.europe-west1-b.c.shop-prod.internal", 3000) && iap.named_by("grafana-1", 3000));
        assert!(!iap.named_by("grafana-1.example.test", 3000) && !iap.named_by("grafana-1.c.other.internal", 3000));
        let bastion = WebThrough::AzureBastion(WebBastion::from_entry("11111111-2222-4333-8444-555555555555", "rg-net/bastion-1/rg-apps/Grafana-1:3000").unwrap());
        assert!(bastion.named_by("grafana-1.abc.bx.internal.cloudapp.net", 3000) && !bastion.named_by("grafana-1.example.test", 3000));
    }

    #[test]
    fn destinations() {
        assert_eq!(forward_destination(None, "panel.internal.example.test", 443).unwrap(), ("panel.internal.example.test".into(), 443));
        assert_eq!(forward_destination(Some("localhost:8443"), "panel.internal.example.test", 443).unwrap(), ("localhost".into(), 8443));
        assert_eq!(forward_destination(Some("127.0.0.1"), "panel.internal.example.test", 8006).unwrap(), ("127.0.0.1".into(), 8006));
        assert_eq!(forward_destination(Some("[::1]:9090"), "a.test", 443).unwrap(), ("::1".into(), 9090));
        assert!(forward_destination(Some("::1:9090"), "a.test", 443).is_err());
        assert!(forward_destination(Some("-oProxyCommand=x"), "a.test", 443).is_err());
        assert!(forward_destination(Some("a.test:0"), "a.test", 443).is_err());
        assert!(forward_destination(Some("a.test:x"), "a.test", 443).is_err());
        assert!(forward_destination(Some("a b"), "a.test", 443).is_err());
    }
}
