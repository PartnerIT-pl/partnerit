//! The `tmux_web_*` MCP tools: an agent's way into a system's web panel through the application's browser.
//!
//! The names keep the `tmux_` prefix of the SSH and RDP tools, so agents find every family the same way. Results are
//! JSON objects in English; `tmux_web_screenshot` adds the PNG as an image content block. They never contain what the
//! user typed (password fields, one-time codes, fields the user edited), and secrets the detector finds in the page are
//! replaced by `[REDACTED:<type>:<n>]` before the result is returned.
//!
//! Deliberately absent: a tool that runs a script in the page (it would read what the user typed and bypass every
//! check here); `pause`/`resume` tools (the user takes and gives back control in the window; the agent asks with
//! `tmux_web_ask_user`); `takeover` (the user's action in the sessions panel).

use crate::guard::summarise_args;
use crate::manager::{WaitFor, WebManager};
use partnerit_desktop_tools::shield::{CallInfo, CALL};
use partnerit_desktop_tools::tool::{done, int_arg, need, schema, str_arg};
use partnerit_desktop_tools::Fail;
use partnerit_mcp::{ArgSummary, CallContext, Reach, Registry, RegistryError, ToolHandler, ToolImage, ToolOutput, ToolSpec};
use partnerit_web::OptionChoice;
use serde_json::{json, Map, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// Names of every tool this module registers.
pub const TOOL_NAMES: &[&str] = &[
    "tmux_web_open",
    "tmux_web_status",
    "tmux_web_sessions",
    "tmux_web_release",
    "tmux_web_close",
    "tmux_web_navigate",
    "tmux_web_back",
    "tmux_web_snapshot",
    "tmux_web_screenshot",
    "tmux_web_click",
    "tmux_web_type",
    "tmux_web_select",
    "tmux_web_key",
    "tmux_web_dialog",
    "tmux_web_wait",
    "tmux_web_tabs",
    "tmux_web_ask_user",
];

const SESSION: &str = "Web session name (ai-...). Optional: without it, the session this conversation holds, or the only session.";
const APPROVAL: &str = "Only when repeating a call the application held for the user's approval: the approval id (ap-...) after approval_wait reported it approved. Valid once, for exactly the same arguments, and only while nothing else happened on the page.";
const REFERENCE: &str = "The element's reference from your last tmux_web_snapshot (the [ref=...] of its line, for example e12)";

fn session_prop() -> Value {
    json!({"type": "string", "description": SESSION})
}

fn approval_prop() -> Value {
    json!({"type": "string", "description": APPROVAL})
}

fn reference_prop() -> Value {
    json!({"type": "string", "description": REFERENCE})
}

fn handler<F, Fut>(mgr: &Arc<WebManager>, f: F) -> ToolHandler
where
    F: Fn(Arc<WebManager>, CallContext, Map<String, Value>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value, Fail>> + Send + 'static,
{
    let mgr = mgr.clone();
    let f = Arc::new(f);
    Arc::new(move |ctx, args| {
        let fut = f(mgr.clone(), ctx, args);
        Box::pin(async move { done(fut.await) })
    })
}

fn seconds(a: &Map<String, Value>, key: &str, max: Duration) -> Result<Option<Duration>, Fail> {
    match int_arg(a, key) {
        None => Ok(None),
        Some(n) if n >= 1 && n as u64 <= max.as_secs() => Ok(Some(Duration::from_secs(n as u64))),
        Some(n) => Err(Fail::usage(partnerit_desktop_tools::limits::out_of_range(
            key,
            n,
            1,
            max.as_secs(),
            "seconds",
            "one call may not keep the session's action lock longer than that, because every other call on the session waits for it",
            "Wait for a shorter time and call again, taking a snapshot between the calls.",
        ))),
    }
}

/// `tmux_web_open`'s `via`: `{"target", "port"}` as `tmux_vnc_connect`'s, `target` may also carry the port
/// (`<account>@<host>:<port>`, as the knowledge base records `via`), and `to`. A string is refused: the MCP host's type
/// check refuses it before the tool runs anyway, and the refusal here says the same for any other caller.
fn via_arg(a: &Map<String, Value>) -> Result<Option<crate::tunnel::WebVia>, Fail> {
    use crate::tunnel::WebVia;
    let malformed = || Fail::usage("`via` has the wrong form: it is the SSH host to tunnel through, as {\"target\": \"<account>@<ssh host>\", \"port\": 22, \"to\": \"<host>[:<port>]\"} (only `target` is required). Nothing was opened. Give it in this form, or leave `via` out for a direct connection.");
    match a.get("via") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(o)) => {
            let target = o.get("target").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| Fail::usage("`via` has no `target`: the tunnel needs the SSH account and host to go through, as <account>@<ssh host>. Nothing was opened. Give `via.target`, or leave `via` out for a direct connection."))?;
            let mut via = WebVia::parse(target).ok_or_else(|| Fail::usage(format!("`via.target` is '{}', but <account>@<ssh host>[:<port>] is expected: the tunnel needs the SSH account and host to go through. Nothing was opened. Ask the user for the SSH account and host; never for the password.", partnerit_desktop_tools::shown(target))))?;
            match o.get("port") {
                None | Some(Value::Null) => {}
                Some(p) => via.port = Some(p.as_i64().ok_or_else(|| Fail::usage("`via.port` is not a whole number: it is the TCP port of the SSH server (usually 22). Nothing was opened. Give an integer, or leave `via.port` out for 22."))?),
            }
            match o.get("to") {
                None | Some(Value::Null) => {}
                Some(Value::String(t)) => via.to = Some(t.clone()),
                Some(_) => return Err(Fail::usage("`via.to` is not a string: it is host[:port] as the SSH host sees the panel. Nothing was opened. Give a string, or leave `via.to` out to use the URL's own host and port.")),
            }
            Ok(Some(via))
        }
        Some(_) => Err(malformed()),
    }
}

/// `tmux_web_open`'s `kubernetes` (job-kps7): `{"context", "namespace", "service" | "pod", "port", "kubeconfig"?}`. The
/// names are checked as Kubernetes names by the knowledge layer before anything runs; here only the form.
fn kube_arg(a: &Map<String, Value>) -> Result<Option<crate::tunnel::WebKube>, Fail> {
    use crate::tunnel::WebKube;
    const FORM: &str = "{\"context\": \"<kubectl context>\", \"namespace\": \"<namespace>\", \"service\": \"<service>\", \"port\": <service port>}";
    let o = match a.get("kubernetes") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(o)) => o,
        Some(_) => return Err(Fail::usage(format!("`kubernetes` has the wrong form: it is the service inside the cluster to forward to, as {FORM} (or `pod` instead of `service`). Nothing was opened. Give it in this form, or leave `kubernetes` out for a direct connection."))),
    };
    let text = |k: &str| -> Result<Option<String>, Fail> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(t)) if !t.trim().is_empty() => Ok(Some(t.trim().to_string())),
            Some(_) => Err(Fail::usage(format!("`kubernetes.{k}` is not a non-empty string. Nothing was opened. Give it as {FORM}."))),
        }
    };
    let context = text("context")?.ok_or_else(|| Fail::usage(format!("`kubernetes` has no `context`: the kubectl context of this core that reaches the cluster (kb_targets lists them). Nothing was opened. Give it as {FORM}.")))?;
    let namespace = text("namespace")?.ok_or_else(|| Fail::usage(format!("`kubernetes` has no `namespace`. Nothing was opened. Give it as {FORM}.")))?;
    let (service, pod) = (text("service")?, text("pod")?);
    if service.is_some() == pod.is_some() {
        return Err(Fail::usage(format!("`kubernetes` needs exactly one of `service` and `pod`: what the core forwards to (prefer the service). Nothing was opened. Give it as {FORM}.")));
    }
    let port = match o.get("port") {
        Some(p) => p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0),
        None => None,
    }
    .ok_or_else(|| Fail::usage(format!("`kubernetes.port` is missing or not a port number from 1 to 65535: the port of the service (or the pod), not the URL's. Nothing was opened. Give it as {FORM}.")))?;
    Ok(Some(WebKube { context, kubeconfig: text("kubeconfig")?, namespace, service, pod, port }))
}

/// `tmux_web_open`'s `aws_ssm` (job-m9st): `{"profile", "target", "port", "remote_host"?}`. The profile, the instance id
/// and the host are checked by the knowledge layer before anything runs; here only the form.
fn ssm_arg(a: &Map<String, Value>) -> Result<Option<crate::tunnel::WebSsm>, Fail> {
    use crate::tunnel::WebSsm;
    const FORM: &str = "{\"profile\": \"<linked AWS profile>\", \"target\": \"<instance id i-...>\", \"port\": <port on the instance>} (add \"remote_host\" for a host the instance reaches)";
    let o = match a.get("aws_ssm") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(o)) => o,
        Some(_) => return Err(Fail::usage(format!("`aws_ssm` has the wrong form: it is the private AWS host to forward to through Session Manager, as {FORM}. Nothing was opened. Give it in this form, or leave `aws_ssm` out for a direct connection."))),
    };
    let text = |k: &str| -> Result<Option<String>, Fail> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(t)) if !t.trim().is_empty() => Ok(Some(t.trim().to_string())),
            Some(_) => Err(Fail::usage(format!("`aws_ssm.{k}` is not a non-empty string. Nothing was opened. Give it as {FORM}."))),
        }
    };
    let profile = text("profile")?.ok_or_else(|| Fail::usage(format!("`aws_ssm` has no `profile`: the linked AWS profile of this core that reaches the account (kb_targets lists them). Nothing was opened. Give it as {FORM}.")))?;
    let target = text("target")?.ok_or_else(|| Fail::usage(format!("`aws_ssm` has no `target`: the id of the instance the Session Manager session runs on. Nothing was opened. Give it as {FORM}.")))?;
    let port = match o.get("port") {
        Some(p) => p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0),
        None => None,
    }
    .ok_or_else(|| Fail::usage(format!("`aws_ssm.port` is missing or not a port number from 1 to 65535: the port on the instance (or on `remote_host`), not the URL's. Nothing was opened. Give it as {FORM}.")))?;
    Ok(Some(WebSsm { profile, target, port, remote_host: text("remote_host")? }))
}

/// `tmux_web_open`'s `gcp_iap` (job-3ie8): `{"project", "zone", "instance", "port"}`. The project, the zone and the
/// instance's name are checked by the knowledge layer before anything runs; here only the form.
fn iap_arg(a: &Map<String, Value>) -> Result<Option<crate::tunnel::WebIap>, Fail> {
    use crate::tunnel::WebIap;
    const FORM: &str = "{\"project\": \"<linked Google Cloud project id>\", \"zone\": \"<zone, e.g. europe-west1-b>\", \"instance\": \"<instance name>\", \"port\": <port on the instance>}";
    let o = match a.get("gcp_iap") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(o)) => o,
        Some(_) => return Err(Fail::usage(format!("`gcp_iap` has the wrong form: it is the private Compute Engine instance to forward to through IAP, as {FORM}. Nothing was opened. Give it in this form, or leave `gcp_iap` out for a direct connection."))),
    };
    let text = |k: &str| -> Result<Option<String>, Fail> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(t)) if !t.trim().is_empty() => Ok(Some(t.trim().to_string())),
            Some(_) => Err(Fail::usage(format!("`gcp_iap.{k}` is not a non-empty string. Nothing was opened. Give it as {FORM}."))),
        }
    };
    let project = text("project")?.ok_or_else(|| Fail::usage(format!("`gcp_iap` has no `project`: the id of a linked Google Cloud project of this core (kb_targets lists them). Nothing was opened. Give it as {FORM}.")))?;
    let zone = text("zone")?.ok_or_else(|| Fail::usage(format!("`gcp_iap` has no `zone`: the zone of the instance. Nothing was opened. Give it as {FORM}.")))?;
    let instance = text("instance")?.ok_or_else(|| Fail::usage(format!("`gcp_iap` has no `instance`: the name of the Compute Engine instance. Nothing was opened. Give it as {FORM}.")))?;
    let port = match o.get("port") {
        Some(p) => p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0),
        None => None,
    }
    .ok_or_else(|| Fail::usage(format!("`gcp_iap.port` is missing or not a port number from 1 to 65535: the port on the instance, not the URL's. Nothing was opened. Give it as {FORM}.")))?;
    Ok(Some(WebIap { project, zone, instance, port }))
}

/// `tmux_web_open`'s `azure_bastion` (job-jh8v): `{"subscription", "bastion", "resource_group", "target", "port"}`. The
/// names, the resource id and that the VM is in the subscription are checked by the knowledge layer before anything runs;
/// here only the form. No `target_ip`: the bastion extension takes an IP address only with IP-based connection and only for
/// the ports 22 and 3389, never a web panel's (see `kb-tools/src/bastion_forward.rs`).
fn bastion_arg(a: &Map<String, Value>) -> Result<Option<crate::tunnel::WebBastion>, Fail> {
    use crate::tunnel::WebBastion;
    const FORM: &str = "{\"subscription\": \"<linked Azure subscription id>\", \"bastion\": \"<Bastion host name>\", \"resource_group\": \"<the Bastion host's resource group>\", \"target\": \"<resource id of the VM>\", \"port\": <port on the VM>}";
    let o = match a.get("azure_bastion") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(o)) => o,
        Some(_) => return Err(Fail::usage(format!("`azure_bastion` has the wrong form: it is the private Azure VM to forward to through an Azure Bastion host, as {FORM}. Nothing was opened. Give it in this form, or leave `azure_bastion` out for a direct connection."))),
    };
    let text = |k: &str| -> Result<Option<String>, Fail> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(t)) if !t.trim().is_empty() => Ok(Some(t.trim().to_string())),
            Some(_) => Err(Fail::usage(format!("`azure_bastion.{k}` is not a non-empty string. Nothing was opened. Give it as {FORM}."))),
        }
    };
    if o.contains_key("target_ip") {
        return Err(Fail::usage(format!("`azure_bastion.target_ip` is not taken: Azure Bastion tunnels to an IP address only on ports 22 and 3389, never to a web panel. Nothing was opened. Give the VM's resource id as `target`: {FORM}.")));
    }
    let subscription = text("subscription")?.ok_or_else(|| Fail::usage(format!("`azure_bastion` has no `subscription`: the id of a linked Azure subscription of this core (kb_targets lists them). Nothing was opened. Give it as {FORM}.")))?;
    let bastion = text("bastion")?.ok_or_else(|| Fail::usage(format!("`azure_bastion` has no `bastion`: the name of the Bastion host. Nothing was opened. Give it as {FORM}.")))?;
    let resource_group = text("resource_group")?.ok_or_else(|| Fail::usage(format!("`azure_bastion` has no `resource_group`: the resource group of the Bastion host. Nothing was opened. Give it as {FORM}.")))?;
    let target = text("target")?.ok_or_else(|| Fail::usage(format!("`azure_bastion` has no `target`: the resource id of the virtual machine. Nothing was opened. Give it as {FORM}.")))?;
    let port = match o.get("port") {
        Some(p) => p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0),
        None => None,
    }
    .ok_or_else(|| Fail::usage(format!("`azure_bastion.port` is missing or not a port number from 1 to 65535: the port on the VM, not the URL's. Nothing was opened. Give it as {FORM}.")))?;
    Ok(Some(WebBastion { subscription, bastion, resource_group, target, port }))
}

/// Registers the tools on `registry`. Each call writes an audit summary of its arguments ([`summarise_args`]: URLs
/// as origin and path, the length of typed text, never a secret).
pub fn register_tools(registry: &Registry, mgr: &Arc<WebManager>) -> Result<(), RegistryError> {
    let summary: ArgSummary = Arc::new(summarise_args);
    let reg = |name: &str, reach: Reach, description: &str, input_schema: Value, h: ToolHandler| {
        let tool = name.to_string();
        let h: ToolHandler = Arc::new(move |ctx: CallContext, args| {
            let info = CallInfo::new(&tool, &ctx.call_id, &args);
            Box::pin(CALL.scope(info, h(ctx, args)))
        });
        registry.register_with_summary(ToolSpec { name: name.into(), description: description.into(), input_schema, reach }, h, Some(summary.clone()))
    };

    reg(
        "tmux_web_open",
        Reach::Connects,
        "Open a system's web panel (an administration page: a router, a hypervisor, a monitoring or backup console) in the PartnerIT application's own browser, visible to the user in the application. Use it whenever the work needs a web page of a system; for a shell prefer the SSH tools. This browser replaces any other: do not start a browser, Playwright, a WebDriver or a debugging port from your shell. A fresh browser profile is used and removed when the session ends. The site you open is allowed; every OTHER site the page leads to (a link, a redirect, a new tab) is asked of the user first, and so is an unknown certificate. NEVER ask for a password: when the page wants one, type into the password field (tmux_web_type) and the application asks the user, who enters it; you never see it. A panel reachable only through an SSH host (what a person reaches with `ssh -L`): give `via`, the SSH account and host; the application opens the SSH tunnel (the user answers its SSH questions in the window) and the page keeps its real address, so give `url` as the panel's own address. A panel reachable only inside a Kubernetes cluster (what a person reaches with `kubectl port-forward`): give `kubernetes` with a linked context of this core (kb_targets), the namespace, the service and its port; the core runs and supervises the port-forward, and the page keeps the address you give (the ingress host the knowledge base lists for the service, or the service's DNS name such as http://grafana.monitoring.svc:3000/). A panel on a private AWS host reachable only through Session Manager (an instance in a private subnet, or an internal load balancer the instance reaches): give `aws_ssm` with a linked AWS profile of this core (kb_targets), the instance id and the port (and `remote_host` for a host the instance reaches); the core runs and supervises the Session Manager port forward, and the page keeps the address you give (the panel's own name, for example the internal load balancer's DNS name). A panel on a private Google Cloud Compute Engine instance (no external address) reachable only through IAP TCP forwarding: give `gcp_iap` with a linked Google Cloud project of this core (kb_targets), the zone, the instance's name and the port; the core runs and supervises the IAP forward, and the page keeps the address you give (the panel's own name, for example the instance's internal DNS name). A panel on a private Azure virtual machine (no public address) reachable only through Azure Bastion: give `azure_bastion` with a linked Azure subscription of this core (kb_targets), the Bastion host's name and resource group, the VM's resource id and the port; the core runs and supervises the Bastion tunnel, and the page keeps the address you give (the panel's own name, for example the VM's private DNS name). Never run ssh, `ssh -L`, `kubectl port-forward`, `aws ssm start-session`, `gcloud compute start-iap-tunnel`, `az network bastion tunnel` or another port forward in your own shell for this. Returns the session name and the page (and the tunnel); then take a snapshot.",
        schema(
            json!({
                "url": {"type": "string", "description": "The full address, http:// or https://"},
                "purpose": {"type": "string", "description": "What you need the page for, in one sentence: the user sees it in every question about this session"},
                "name": {"type": "string", "description": "Optional session name ai-<host-or-task> (default ai-web-<host>)"},
                "placement": {"type": "string", "enum": ["core", "local"], "description": "Where the browser runs. `core` (the default): on the PartnerIT core's computer, the user watches it in the application. `local`: on the user's own computer, every connection still going through the core; use it only when the user asks for it. A local session works only while the user's application window is connected (otherwise calls fail with web_window_detached)."},
                // An object, as `tmux_vnc_connect`'s `via` (the MCP host checks the type, so there is no string form).
                "via": {
                    "type": "object",
                    "description": "SSH tunnel for a panel reachable only through an SSH host (no password: the user types it in the window). Only the URL's own host and port go through the tunnel; the browser keeps the panel's name for its certificate and cookies. The tunnel closes with the session.",
                    "properties": {
                        "target": {"type": "string", "description": "<account>@<ssh host>, or <account>@<ssh host>:<ssh port> as the knowledge base records `via`"},
                        "port": {"type": "integer", "description": "SSH port, default 22 (or the port in `target`)"},
                        "to": {"type": "string", "description": "host[:port] the SSH host connects to, as it sees the panel (for example localhost:8443 when the panel listens only on the SSH host itself); default the URL's host and port"},
                    },
                    "required": ["target"],
                },
                // job-kps7: not together with `via`.
                "kubernetes": {
                    "type": "object",
                    "description": "kubectl port-forward run by the core, for a panel reachable only inside a Kubernetes cluster (not together with `via`). The context must be linked to a cluster of the registry (kb_targets lists the linked ones; kb_add_cluster links one); a cluster outside your workspace is asked of the user. Only the URL's own host and port go to the forward, so give `url` with the name the panel expects (an ingress host from kb_system, or the service DNS name). The forward closes with the session.",
                    "properties": {
                        "context": {"type": "string", "description": "A linked kubectl context of this core"},
                        "namespace": {"type": "string", "description": "The namespace of the service or pod"},
                        "service": {"type": "string", "description": "The service to forward to (give this or `pod`)"},
                        "pod": {"type": "string", "description": "A pod to forward to, when there is no service"},
                        "port": {"type": "integer", "description": "The port of the service or pod (not the URL's port)"},
                        "kubeconfig": {"type": "string", "description": "The context's configuration file as kb_targets names it, only when several files have a context of that name"},
                    },
                    "required": ["context", "namespace", "port"],
                },
                // job-m9st: not together with `via` or `kubernetes`.
                "aws_ssm": {
                    "type": "object",
                    "description": "Session Manager port forward run by the core, for a panel on a private AWS host (not together with `via` or `kubernetes`). The profile must be linked to an account of the registry (kb_targets lists the linked ones; kb_add_cloud_account links one); an account outside your workspace is asked of the user. Without `remote_host` the forward reaches the port on the instance itself (document AWS-StartPortForwardingSession), with it a host the instance reaches (AWS-StartPortForwardingSessionToRemoteHost). Only the URL's own host and port go to the forward, so give `url` with the panel's real name. An expired SSO login is refused with the command the user runs; never log in yourself. The forward closes with the session.",
                    "properties": {
                        "profile": {"type": "string", "description": "A linked AWS profile of this core"},
                        "target": {"type": "string", "description": "The instance id (i-...) the Session Manager session runs on; it must be a managed node"},
                        "port": {"type": "integer", "description": "The port on the instance, or on remote_host (not the URL's port)"},
                        "remote_host": {"type": "string", "description": "A DNS name or IPv4 address the instance connects to, such as an internal load balancer; leave out for the instance itself"},
                    },
                    "required": ["profile", "target", "port"],
                },
                // job-3ie8: not together with `via`, `kubernetes` or `aws_ssm`.
                "gcp_iap": {
                    "type": "object",
                    "description": "IAP TCP forward run by the core (gcloud compute start-iap-tunnel), for a panel on a private Google Cloud Compute Engine instance without an external address (not together with `via`, `kubernetes` or `aws_ssm`). The project must be linked to an account of the registry (kb_targets lists the linked ones; kb_add_cloud_account with provider gcp links one); a project outside your workspace is asked of the user. The instance's network needs a firewall rule that lets IAP (35.235.240.0/20) reach the port, and the login needs the role IAP-secured Tunnel User; when either is missing the call says so: tell the user, do not change IAM or firewall rules. Only the URL's own host and port go to the forward, so give `url` with the panel's real name. An expired login is refused with the command the user runs; never log in yourself. The forward closes with the session.",
                    "properties": {
                        "project": {"type": "string", "description": "The id of a linked Google Cloud project of this core"},
                        "zone": {"type": "string", "description": "The zone of the instance, for example europe-west1-b"},
                        "instance": {"type": "string", "description": "The name of the Compute Engine instance"},
                        "port": {"type": "integer", "description": "The port on the instance (not the URL's port)"},
                    },
                    "required": ["project", "zone", "instance", "port"],
                },
                // job-jh8v: not together with `via`, `kubernetes`, `aws_ssm` or `gcp_iap`.
                "azure_bastion": {
                    "type": "object",
                    "description": "Azure Bastion native-client tunnel run by the core (az network bastion tunnel), for a panel on a private Azure virtual machine without a public address (not together with `via`, `kubernetes`, `aws_ssm` or `gcp_iap`). The subscription must be linked to an account of the registry (kb_targets lists the linked ones; kb_add_cloud_account with provider azure links one), and the VM must be in it; a subscription outside your workspace is asked of the user. The Bastion host needs the Standard or Premium SKU with native client support; when it lacks it, or the core lacks the az extension bastion, the call says so: tell the user, do not change the Bastion host and do not install the extension. Only the URL's own host and port go to the tunnel, so give `url` with the panel's real name. An expired login is refused with the command the user runs; never log in yourself. The tunnel closes with the session.",
                    "properties": {
                        "subscription": {"type": "string", "description": "The id of a linked Azure subscription of this core (the Bastion host's and the VM's)"},
                        "bastion": {"type": "string", "description": "The name of the Azure Bastion host"},
                        "resource_group": {"type": "string", "description": "The resource group of the Bastion host"},
                        "target": {"type": "string", "description": "The resource id of the virtual machine: /subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.Compute/virtualMachines/<name>"},
                        "port": {"type": "integer", "description": "The port on the VM (not the URL's port)"},
                    },
                    "required": ["subscription", "bastion", "resource_group", "target", "port"],
                },
            }),
            &["url", "purpose"],
        ),
        handler(mgr, |m, c, a| async move {
            let url = need(&a, "url")?.to_string();
            let purpose = need(&a, "purpose")?.to_string();
            let through = match (via_arg(&a)?, kube_arg(&a)?, ssm_arg(&a)?, iap_arg(&a)?, bastion_arg(&a)?) {
                (Some(v), None, None, None, None) => Some(crate::tunnel::WebThrough::Ssh(v)),
                (None, Some(k), None, None, None) => Some(crate::tunnel::WebThrough::Kubernetes(k)),
                (None, None, Some(s), None, None) => Some(crate::tunnel::WebThrough::AwsSsm(s)),
                (None, None, None, Some(i), None) => Some(crate::tunnel::WebThrough::GcpIap(i)),
                (None, None, None, None, Some(b)) => Some(crate::tunnel::WebThrough::AzureBastion(b)),
                (None, None, None, None, None) => None,
                _ => return Err(Fail::usage("`via`, `kubernetes`, `aws_ssm`, `gcp_iap` and `azure_bastion` are five ways to the panel: an SSH host, a port-forward into a Kubernetes cluster, a Session Manager port forward to a private AWS host, an IAP TCP forward to a private Google Cloud instance, or an Azure Bastion tunnel to a private Azure VM. Nothing was opened. Give only the one the panel needs.")),
            };
            m.open_through(&c.conversation, &url, &purpose, str_arg(&a, "name"), str_arg(&a, "placement"), through).await
        }),
    )?;

    reg(
        "tmux_web_status",
        Reach::Session,
        "State of a web session: READY or PAUSED (the user has control of the page), the page, the lease, the fields the user edited (without values). Does not take the session.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.status(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_web_sessions",
        Reach::Session,
        "List the web sessions with their page, state and which conversation holds them. Do not use a session held by another conversation; ask the user.",
        schema(json!({}), &[]),
        handler(mgr, |m, c, _a| async move { Ok(m.sessions(&c.conversation)) }),
    )?;

    reg(
        "tmux_web_release",
        Reach::Session,
        "Release this conversation's hold on the web session, so another conversation may use it at once. The browser stays open.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.release(&c.conversation, str_arg(&a, "session")) }),
    )?;

    reg(
        "tmux_web_close",
        Reach::Session,
        "Close the web session: the browser ends and its profile (cookies, the login) is removed.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.close(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_web_navigate",
        Reach::Session,
        "Open a URL in the session's current tab and wait for it to load. A site new to this session is asked of the user first (the call waits for the answer); a refused site stays refused for the session.",
        schema(json!({"url": {"type": "string", "description": "The full address, http:// or https://"}, "session": session_prop()}), &["url"]),
        handler(mgr, |m, c, a| async move {
            let url = need(&a, "url")?.to_string();
            m.navigate(&c.conversation, str_arg(&a, "session"), &url).await
        }),
    )?;

    reg(
        "tmux_web_back",
        Reach::Session,
        "Go one page back in the current tab (the browser's Back).",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.back(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    reg(
        "tmux_web_snapshot",
        Reach::Session,
        "Read the current page as text: one line per element, `- <role> \"<name>\" [ref=<reference>]`, with headings, text, links, buttons, fields (and their values), options, frames. Act on elements by these references; they are valid until the page changes, and only for the conversation that took the snapshot, so take a new one after every navigation and before acting. Values of password fields and of fields the user edited are never shown; secrets on the page are replaced by a marker. Prefer this to screenshots.",
        schema(json!({"session": session_prop()}), &[]),
        handler(mgr, |m, c, a| async move { m.snapshot(&c.conversation, str_arg(&a, "session")).await }),
    )?;

    {
        let mgr2 = mgr.clone();
        let h: ToolHandler = Arc::new(move |ctx: CallContext, a: Map<String, Value>| {
            let m = mgr2.clone();
            Box::pin(async move {
                match m.screenshot(&ctx.conversation, str_arg(&a, "session"), str_arg(&a, "reference")).await {
                    Ok((v, png)) => Ok(ToolOutput::text_with_image(serde_json::to_string_pretty(&v).unwrap_or_default(), ToolImage::png(png))),
                    Err(f) => done(Err(f)),
                }
            })
        });
        reg(
            "tmux_web_screenshot",
            Reach::Session,
            "A PNG picture of the current tab's visible part, or of one element (`reference`). Use it when the layout matters (a chart, a console, a map); read text with tmux_web_snapshot. Refused when the page shows a secret (a picture cannot be redacted). Fields the user edited are covered.",
            schema(json!({"reference": reference_prop(), "session": session_prop()}), &[]),
            h,
        )?;
    }

    reg(
        "tmux_web_click",
        Reach::Session,
        "Click an element by its reference (it is scrolled into view first). A click on an element whose name looks irreversible (Delete, Remove, Reset, Restart, Uninstall, ...) is held for the user's approval: the result is a normal answer (not an error) whose first line starts with \"NOT RUN\", with held_for_approval and an approval id; call approval_wait with it and, if approved, repeat this exact call with `approval`. An approval is void once anything else happened on the page.",
        schema(json!({"reference": reference_prop(), "session": session_prop(), "approval": approval_prop()}), &["reference"]),
        handler(mgr, |m, c, a| async move {
            let r = need(&a, "reference")?.to_string();
            m.click(&c.conversation, str_arg(&a, "session"), &r, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_web_type",
        Reach::Session,
        "Type text into a field by its reference (`clear`: replace what is there, default true). Never type a password, a one-time code or another secret: text with a secret is recorded as an incident. Typing into a password or one-time-code field is refused, and the application asks the user to enter the value instead; the result says whether the user did (refused_field with user_answer provided) and the field then holds it. Text that looks like a destructive shell command is held for the user's approval (see tmux_web_click).",
        schema(
            json!({
                "reference": reference_prop(),
                "text": {"type": "string"},
                "clear": {"type": "boolean", "description": "Replace the field's content (default true)"},
                "session": session_prop(),
                "approval": approval_prop(),
            }),
            &["reference", "text"],
        ),
        handler(mgr, |m, c, a| async move {
            let r = need(&a, "reference")?.to_string();
            let text = a.get("text").and_then(Value::as_str).ok_or_else(|| Fail::usage(partnerit_desktop_tools::limits::missing("text", "the characters to type into the element (an empty string is allowed when `clear` is true)", "Give the text and call again.")))?.to_string();
            let clear = a.get("clear").and_then(Value::as_bool).unwrap_or(true);
            m.type_text(&c.conversation, str_arg(&a, "session"), &r, &text, clear, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_web_select",
        Reach::Session,
        "Choose an option of a drop-down list (<select>) by its reference: give `option` (the visible label), `value`, or `index` (from 0). An option whose label looks irreversible is held for the user's approval (see tmux_web_click).",
        schema(
            json!({
                "reference": reference_prop(),
                "option": {"type": "string", "description": "The option's visible label"},
                "value": {"type": "string", "description": "The option's value attribute"},
                "index": {"type": "integer", "description": "The option's position from 0"},
                "session": session_prop(),
                "approval": approval_prop(),
            }),
            &["reference"],
        ),
        handler(mgr, |m, c, a| async move {
            let r = need(&a, "reference")?.to_string();
            let choice = match (str_arg(&a, "option"), str_arg(&a, "value"), int_arg(&a, "index")) {
                (Some(l), None, None) => OptionChoice::Label(l.to_string()),
                (None, Some(v), None) => OptionChoice::Value(v.to_string()),
                (None, None, Some(i)) if i >= 0 => OptionChoice::Index(i as usize),
                _ => return Err(Fail::usage("Exactly one of `option` (the label), `value` or `index` (counted from 0, not negative) must be given: two of them could name two different options, none names nothing. Nothing was selected. Give one of them.")),
            };
            m.select(&c.conversation, str_arg(&a, "session"), &r, choice, str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_web_key",
        Reach::Session,
        "Press one key with modifiers, for example \"Enter\", \"Escape\", \"Tab\", \"Control+a\", \"Shift+Tab\", \"ArrowDown\", to the element `reference` (focused first) or to the focused element. Enter or Space on an element with an irreversible name, Enter that submits a form through such a button, and dangerous combinations (Alt+F4, Control+Alt+Delete) are held for the user's approval (see tmux_web_click).",
        schema(
            json!({
                "key": {"type": "string", "description": "Modifiers (Control, Shift, Alt, Meta) and a key name joined with +"},
                "reference": reference_prop(),
                "session": session_prop(),
                "approval": approval_prop(),
            }),
            &["key"],
        ),
        handler(mgr, |m, c, a| async move {
            let key = need(&a, "key")?.to_string();
            m.key(&c.conversation, str_arg(&a, "session"), &key, str_arg(&a, "reference"), str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_web_dialog",
        Reach::Session,
        "Answer the page's dialog (alert, confirm, prompt, or leaving the page), which results report under `dialog`: `accept` true (OK) or false (Cancel). For a prompt, `text` is the answer; it must not be a password or another secret. Accepting a confirmation whose message looks irreversible is held for the user's approval (see tmux_web_click).",
        schema(
            json!({
                "accept": {"type": "boolean"},
                "text": {"type": "string", "description": "The answer to a prompt dialog"},
                "session": session_prop(),
                "approval": approval_prop(),
            }),
            &["accept"],
        ),
        handler(mgr, |m, c, a| async move {
            let accept = a.get("accept").and_then(Value::as_bool).ok_or_else(|| Fail::usage(partnerit_desktop_tools::limits::missing("accept", "true to accept the page's dialog, false to dismiss it", "Give true or false and call again.")))?;
            m.dialog(&c.conversation, str_arg(&a, "session"), accept, str_arg(&a, "text"), str_arg(&a, "approval")).await
        }),
    )?;

    reg(
        "tmux_web_wait",
        Reach::Session,
        "Wait until the current page has loaded (`for` load), shows a text (`for` text with `text`), or has an element (`for` element with `role` and/or `name`, a part of its name), at most `timeout_s` seconds (default 10, at most 120). Returns found true or false, and the element's reference.",
        schema(
            json!({
                "for": {"type": "string", "enum": ["load", "text", "element"]},
                "text": {"type": "string"},
                "role": {"type": "string", "description": "The element's role as in the snapshot (button, link, textbox, ...)"},
                "name": {"type": "string", "description": "A part of the element's name"},
                "timeout_s": {"type": "integer"},
                "session": session_prop(),
            }),
            &["for"],
        ),
        handler(mgr, |m, c, a| async move {
            let what = match need(&a, "for")? {
                "load" => WaitFor::Load,
                "text" => WaitFor::Text(need(&a, "text")?.to_string()),
                "element" => {
                    let (role, name) = (str_arg(&a, "role").map(str::to_string), str_arg(&a, "name").map(str::to_string));
                    if role.is_none() && name.is_none() {
                        return Err(Fail::usage("`for` is element, but neither `role` nor `name` says which element to wait for. Nothing was waited for. Give `role`, `name` or both."));
                    }
                    WaitFor::Element { role, name }
                }
                other => return Err(Fail::usage(partnerit_desktop_tools::limits::not_one_of("for", partnerit_desktop_tools::shown(other), "load, text, element", "these are the only conditions the tool can wait for"))),
            };
            let t = seconds(&a, "timeout_s", crate::manager::MAX_WAIT)?.unwrap_or(Duration::from_secs(10));
            m.wait(&c.conversation, str_arg(&a, "session"), what, t).await
        }),
    )?;

    reg(
        "tmux_web_tabs",
        Reach::Session,
        "The session's tabs: `action` list, switch (to `tab`, its id or number in the list) or close (`tab`). A tab the page opens from the current one becomes the current one. Take a snapshot after switching.",
        schema(
            json!({
                "action": {"type": "string", "enum": ["list", "switch", "close"]},
                "tab": {"type": "string", "description": "A tab's id or its number in the list"},
                "session": session_prop(),
            }),
            &["action"],
        ),
        handler(mgr, |m, c, a| async move {
            let action = need(&a, "action")?.to_string();
            m.tabs(&c.conversation, str_arg(&a, "session"), &action, str_arg(&a, "tab")).await
        }),
    )?;

    reg(
        "tmux_web_ask_user",
        Reach::Session,
        "Ask the user to do something on the page themselves (log in with more than a password, such as a passkey or a security key; solve a check; confirm a choice only they can make). The user sees your `message` in the application, takes control of the page, and gives it back. The call returns when the user is done or declines, or after `timeout_s` (default 120, at most 900): outcome done, declined or timed_out, and the fields the user edited (without their values). Do not put a secret in the message.",
        schema(
            json!({
                "message": {"type": "string", "description": "What the user should do, in one or two sentences"},
                "timeout_s": {"type": "integer"},
                "session": session_prop(),
            }),
            &["message"],
        ),
        handler(mgr, |m, c, a| async move {
            let message = need(&a, "message")?.to_string();
            let t = seconds(&a, "timeout_s", crate::manager::MAX_ASK)?;
            m.ask_user(&c.conversation, str_arg(&a, "session"), &message, t).await
        }),
    )?;
    Ok(())
}

#[cfg(test)]
mod via_tests {
    use super::*;

    fn kube(v: Value) -> Result<Option<crate::tunnel::WebKube>, Fail> {
        let mut a = Map::new();
        a.insert("kubernetes".into(), v);
        kube_arg(&a)
    }

    fn ssm(v: Value) -> Result<Option<crate::tunnel::WebSsm>, Fail> {
        let mut a = Map::new();
        a.insert("aws_ssm".into(), v);
        ssm_arg(&a)
    }

    fn iap(v: Value) -> Result<Option<crate::tunnel::WebIap>, Fail> {
        let mut a = Map::new();
        a.insert("gcp_iap".into(), v);
        iap_arg(&a)
    }

    fn bastion(v: Value) -> Result<Option<crate::tunnel::WebBastion>, Fail> {
        let mut a = Map::new();
        a.insert("azure_bastion".into(), v);
        bastion_arg(&a)
    }

    #[test]
    fn azure_bastion_forms() {
        assert_eq!(bastion_arg(&Map::new()).unwrap(), None);
        let vm = "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1";
        let ok = json!({"subscription": "11111111-2222-4333-8444-555555555555", "bastion": "bastion-1", "resource_group": "rg-net", "target": vm, "port": 3000});
        let b = bastion(ok.clone()).unwrap().unwrap();
        assert_eq!((b.subscription.as_str(), b.bastion.as_str(), b.resource_group.as_str(), b.target.as_str(), b.port), ("11111111-2222-4333-8444-555555555555", "bastion-1", "rg-net", vm, 3000));
        let without = |k: &str| {
            let mut o = ok.clone();
            o.as_object_mut().unwrap().remove(k);
            o
        };
        let with = |k: &str, v: Value| {
            let mut o = ok.clone();
            o[k] = v;
            o
        };
        for bad in [json!("bastion-1"), without("subscription"), without("bastion"), without("resource_group"), without("target"), without("port"), with("port", json!(0)), with("port", json!(70000)), with("bastion", json!(5)), with("target", json!("")), with("target_ip", json!("10.0.0.4"))] {
            let f = bastion(bad.clone()).unwrap_err();
            assert_eq!(f.kind, "usage", "{bad}");
            assert!(f.message.contains("Nothing was opened"), "{bad}: {}", f.message);
        }
    }

    #[test]
    fn gcp_iap_forms() {
        assert_eq!(iap_arg(&Map::new()).unwrap(), None);
        let i = iap(json!({"project": "shop-prod-123", "zone": "europe-west1-b", "instance": "grafana-1", "port": 3000})).unwrap().unwrap();
        assert_eq!((i.project.as_str(), i.zone.as_str(), i.instance.as_str(), i.port), ("shop-prod-123", "europe-west1-b", "grafana-1", 3000));
        for bad in [
            json!("grafana-1"),
            json!({"zone": "europe-west1-b", "instance": "grafana-1", "port": 80}),
            json!({"project": "p", "instance": "grafana-1", "port": 80}),
            json!({"project": "p", "zone": "europe-west1-b", "port": 80}),
            json!({"project": "p", "zone": "europe-west1-b", "instance": "grafana-1"}),
            json!({"project": "p", "zone": "europe-west1-b", "instance": "grafana-1", "port": 0}),
            json!({"project": "p", "zone": "europe-west1-b", "instance": "grafana-1", "port": 70000}),
            json!({"project": "p", "zone": "europe-west1-b", "instance": 5, "port": 80}),
            json!({"project": "", "zone": "europe-west1-b", "instance": "grafana-1", "port": 80}),
        ] {
            let f = iap(bad.clone()).unwrap_err();
            assert_eq!(f.kind, "usage", "{bad}");
            assert!(f.message.contains("Nothing was opened"), "{bad}: {}", f.message);
        }
    }

    #[test]
    fn aws_ssm_forms() {
        assert_eq!(ssm_arg(&Map::new()).unwrap(), None);
        let s = ssm(json!({"profile": "shop-sso", "target": "i-0123456789abcdef0", "port": 8080})).unwrap().unwrap();
        assert_eq!((s.profile.as_str(), s.target.as_str(), s.port, s.remote_host), ("shop-sso", "i-0123456789abcdef0", 8080, None));
        let s = ssm(json!({"profile": "p", "target": "i-0123456789abcdef0", "port": 443, "remote_host": "internal-lb.example.test"})).unwrap().unwrap();
        assert_eq!(s.remote_host.as_deref(), Some("internal-lb.example.test"));
        for bad in [
            json!("i-0123456789abcdef0"),
            json!({"target": "i-0123456789abcdef0", "port": 80}),
            json!({"profile": "p", "port": 80}),
            json!({"profile": "p", "target": "i-0123456789abcdef0"}),
            json!({"profile": "p", "target": "i-0123456789abcdef0", "port": 0}),
            json!({"profile": "p", "target": "i-0123456789abcdef0", "port": 70000}),
            json!({"profile": "p", "target": "i-0123456789abcdef0", "port": "80"}),
            json!({"profile": "p", "target": 5, "port": 80}),
            json!({"profile": "p", "target": "i-0123456789abcdef0", "port": 80, "remote_host": ""}),
        ] {
            let f = ssm(bad.clone()).unwrap_err();
            assert_eq!(f.kind, "usage", "{bad}");
            assert!(f.message.contains("Nothing was opened"), "{bad}: {}", f.message);
        }
    }

    #[test]
    fn kubernetes_forms() {
        assert_eq!(kube_arg(&Map::new()).unwrap(), None);
        let k = kube(json!({"context": "k3s-demo", "namespace": "shop", "service": "grafana", "port": 3000})).unwrap().unwrap();
        assert_eq!((k.context.as_str(), k.namespace.as_str(), k.service.as_deref(), k.pod, k.port, k.kubeconfig), ("k3s-demo", "shop", Some("grafana"), None, 3000, None));
        let k = kube(json!({"context": "c", "namespace": "n", "pod": "web-0", "port": 80, "kubeconfig": "~/.kube/other"})).unwrap().unwrap();
        assert_eq!((k.pod.as_deref(), k.kubeconfig.as_deref()), (Some("web-0"), Some("~/.kube/other")));
        for bad in [
            json!("k3s-demo"),
            json!({"namespace": "n", "service": "s", "port": 80}),
            json!({"context": "c", "service": "s", "port": 80}),
            json!({"context": "c", "namespace": "n", "port": 80}),
            json!({"context": "c", "namespace": "n", "service": "s", "pod": "p", "port": 80}),
            json!({"context": "c", "namespace": "n", "service": "s"}),
            json!({"context": "c", "namespace": "n", "service": "s", "port": 0}),
            json!({"context": "c", "namespace": "n", "service": "s", "port": 70000}),
            json!({"context": "c", "namespace": "n", "service": "s", "port": "80"}),
            json!({"context": 5, "namespace": "n", "service": "s", "port": 80}),
        ] {
            let f = kube(bad.clone()).unwrap_err();
            assert_eq!(f.kind, "usage", "{bad}");
            assert!(f.message.contains("Nothing was opened"), "{bad}: {}", f.message);
        }
    }

    fn via(v: Value) -> Result<Option<crate::tunnel::WebVia>, Fail> {
        let mut a = Map::new();
        a.insert("via".into(), v);
        via_arg(&a)
    }

    #[test]
    fn via_forms() {
        assert_eq!(via_arg(&Map::new()).unwrap(), None);
        assert_eq!(via(Value::Null).unwrap(), None);
        let v = via(json!({"target": "tester@bastion.example.test:2222"})).unwrap().unwrap();
        assert_eq!((v.target.as_str(), v.port, v.to), ("tester@bastion.example.test", Some(2222), None));
        let v = via(json!({"target": "tester@bastion.example.test", "port": 22, "to": "localhost:8443"})).unwrap().unwrap();
        assert_eq!((v.target.as_str(), v.port, v.to.as_deref()), ("tester@bastion.example.test", Some(22), Some("localhost:8443")));
        for bad in [json!("tester@bastion.example.test"), json!({"target": "bastion.example.test"}), json!(""), json!(5), json!({"port": 22}), json!({"target": "t@h", "port": "x"}), json!({"target": "t@h", "to": 5})] {
            let f = via(bad.clone()).unwrap_err();
            assert_eq!(f.kind, "usage", "{bad}");
            assert!(f.message.contains("Nothing was opened"), "{bad}: {}", f.message);
        }
    }
}
