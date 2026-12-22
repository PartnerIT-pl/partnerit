//! The person's own web sessions on the services' side (design job-w646.1, sections 4, 6.2 and 10; job-w646.6): the
//! commands `user_web_open` and `web_open_external`.
//!
//! # `user_web_open`
//!
//! Arguments (camelCase, as the page writes them): `{hostId?, entry?, url?, label?, attempt?, via?, viaTo?, kubernetes?,
//! awsSsm?, gcpIap?}`.
//! - `hostId` + `entry`: the panel's address comes from that access entry of the host (`host_access`; protocol `web`,
//!   its `url`). A `url` given as well overrides the entry's (the person edited it in the menu).
//! - Without `entry`: `url` is required.
//! - `label`: the name part of `user-web-<label>`; default: the registry's machine name of `hostId`, else the URL's
//!   host.
//!
//! - `attempt`: names the attempt for `user_open_cancel` (`attempts.rs`). It lasts until the page is loaded.
//! - `via` (job-vygv): `account@host[:port]` of an SSH host the panel is reached through (what a person does with
//!   `ssh -L`); default the access entry's `via`. The core opens the tunnel in the person's name first: its questions
//!   (host key, password) are the window's SSH questions, the person's `user_open_cancel` ends it. The browser keeps the
//!   panel's real address; only the URL's own `host:port` goes through the tunnel, which ends with the session and
//!   shows as the session's `tunnel` row. `viaTo`: `host[:port]` the SSH host connects to, as it sees the panel
//!   (default the URL's host and port; for a panel on the SSH host's own loopback, for example `localhost:8443`).
//!   Errors: `bad_via` (not `account@host[:port]`), and the tunnel's own kinds (`no_tunnel`, `usage`, the SSH layer's
//!   connect failures) with the SSH layer's message.
//! - `kubernetes` (job-kps7): `{context?, kubeconfig?, namespace, service?, pod?, port}`, a service (or a pod) inside a
//!   cluster that the core reaches through `kubectl port-forward` with a linked context; default the access entry's
//!   `kubernetes` (`<namespace>/service/<name>:<port>`, an entry of a cluster's record). `context` defaults to this
//!   core's first linked context of `hostId` (a cluster). `hostId` may name a cluster only with a forward. The browser
//!   keeps the URL's name; the forward shows as the session's `tunnel` row (kind `kubernetes`) and ends with it; the way in
//!   is recorded on the cluster's record. Not together with `via`. Errors: `bad_kubernetes` (malformed, or with `via`),
//!   `no_context` (no linked context of the cluster on this core), and the forward's own kinds (`not_linked`,
//!   `unknown_context`, `needs_kubeconfig`, `context_unusable`, `tool_missing`, `forward_failed`).
//! - `awsSsm` (job-m9st): `{profile?, target, port, remoteHost?}`, a private AWS host the core reaches through a Session
//!   Manager port forward with a linked AWS profile: the instance `target` itself, or `remoteHost` as the instance reaches
//!   it; default the access entry's `aws_ssm` (`<instance>:<port>` or `<instance>/<host>:<port>`, an entry of an account's
//!   record). `profile` defaults to this core's first linked profile of `hostId` (a cloud account). `hostId` may name a
//!   cloud account only with a forward. As for `kubernetes`: the browser keeps the URL's name, the forward shows as the
//!   session's `tunnel` row (kind `aws_ssm`) and ends with it, the way in is recorded on the account's record. Not
//!   together with `via` or `kubernetes`. Errors: `bad_aws_ssm` (malformed, or with another way), `no_profile` (no
//!   linked profile of the account on this core), and the forward's own kinds (`not_linked`, `unknown_profile`,
//!   `profile_unusable`, `login_expired`, `tool_missing`, `forward_failed`).
//! - `gcpIap` (job-3ie8): `{project?, zone, instance, port}`, a private Compute Engine instance the core reaches through an
//!   IAP TCP forward in a linked Google Cloud project; default the access entry's `gcp_iap` (`<zone>/<instance>:<port>`,
//!   an entry of a project's account record). `project` defaults to this core's first linked project of `hostId` (a cloud
//!   account of Google Cloud). As for `awsSsm`: `hostId` may name a cloud account with it, the browser keeps the URL's
//!   name, the forward shows as the session's `tunnel` row (kind `gcp_iap`) and ends with it, the way in is recorded on the
//!   project's record. Not together with another way. Errors: `bad_gcp_iap` (malformed, or with another way),
//!   `no_project` (no linked project of the account on this core), and the forward's own kinds (`not_linked`,
//!   `unknown_project`, `project_unusable`, `login_expired`, `tool_missing`, `forward_failed`).
//!
//! The session is a web session of this core (the window sends the command to the core the person chose, design 5),
//! in the person's custody, with the person in control from the start; the browser runs where the core's setting
//! `web_local` says. The panel's origin counts as an address the person typed: no question for it. What the person
//! types into the page (a login form's password) goes from the window's view into the page only; nothing of it passes
//! through these arguments or the audit log.
//!
//! Without a `hostId`, once the page is loaded, its certificate good or accepted by the person, the way in is recorded on
//! the host at the typed address, which is recorded when nobody knew it (`person_record.rs`); with a `hostId`, on the host
//! the person chose (job-9joi). A page that did not load and a cancelled attempt record nothing.
//!
//! The result is `{session, url, placement, external}`: the session's name (open its view with `web_view_open`; the
//! row in `sessions` has `kind: "web"` and the `person` object), the page as origin and path, `core` or `local`, and
//! whether "Open in your browser" may be offered for this core (`web_open_external` would be allowed). Errors are
//! `ApiError` `user_web_open_failed` with `{kind, detail}`: `kind` is `no_url`, `no_entry`, `bad_url`,
//! `blocked_secret`, `no_browser`, `launch_failed`, `unsupported_platform`, `web_window_detached`.
//!
//! # `web_open_external`
//!
//! Arguments: `{hostId?, entry?, url?}`, resolved as above. Allowed only when the window that sends it runs on this
//! core's computer (the local core: the person's system browser then reaches what the core reaches); refused for a
//! window linked from another computer (a jumphost core), whose network position differs (the owner's decision 4).
//! Records `web_opened_externally` (`url` as origin and path, `origin`, `host_id`, `entry`, `opened_by: "user"`, `by`)
//! and returns `{url}`, the address the window hands to the system browser. Nothing else is guarded: the system
//! browser has no gate, no audit and no take-over (design 4.2 (c)). Errors: `web_open_external_failed` with `{kind,
//! detail}`: `not_local_core`, and the address kinds of `user_web_open`.

use crate::display::LinkPlace;
use crate::error::ApiError;
use crate::services::Services;
use partnerit_web::{origin_and_path, origin_of};
use partnerit_tool_common::attempt::AttemptState;
use partnerit_web_tools::PersonOpen;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

/// The arguments of `user_web_open`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserWebOpen {
    pub host_id: Option<String>,
    /// The id of a `web` access entry of `host_id`.
    pub entry: Option<String>,
    pub url: Option<String>,
    pub label: Option<String>,
    pub attempt: Option<String>,
    /// `account@host[:port]` of the SSH host to tunnel through.
    pub via: Option<String>,
    /// `host[:port]` the SSH host connects to (default the URL's host and port).
    pub via_to: Option<String>,
    /// A service or a pod inside a cluster, reached through the core's `kubectl port-forward` (job-kps7).
    pub kubernetes: Option<UserKube>,
    /// A private AWS host, reached through the core's Session Manager port forward (job-m9st).
    pub aws_ssm: Option<UserSsm>,
    /// A private Compute Engine instance, reached through the core's IAP TCP forward (job-3ie8).
    pub gcp_iap: Option<UserIap>,
}

/// `user_web_open`'s `gcpIap`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserIap {
    /// A linked Google Cloud project of this core; default the first linked project of `hostId`.
    pub project: Option<String>,
    pub zone: String,
    pub instance: String,
    pub port: u16,
}

/// `user_web_open`'s `awsSsm`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserSsm {
    /// A linked AWS profile of this core; default the first linked profile of `hostId`.
    pub profile: Option<String>,
    pub target: String,
    pub port: u16,
    pub remote_host: Option<String>,
}

/// `user_web_open`'s `kubernetes`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserKube {
    /// A linked context of this core; default the first linked context of `hostId`.
    pub context: Option<String>,
    pub kubeconfig: Option<String>,
    pub namespace: String,
    pub service: Option<String>,
    pub pod: Option<String>,
    pub port: u16,
}

/// The result of `user_web_open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserWebOpened {
    pub session: String,
    pub url: String,
    pub placement: &'static str,
    /// "Open in your browser" may be offered: the window runs on this core's computer.
    pub external: bool,
}

/// The arguments of `web_open_external`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebOpenExternal {
    pub host_id: Option<String>,
    pub entry: Option<String>,
    pub url: Option<String>,
}

/// The panel to open: the address, the registry host and the default label.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Panel {
    url: String,
    host_id: Option<String>,
    entry: Option<String>,
    label: Option<String>,
    /// The access entry's `via` (`account@host[:port]`), when it has one.
    via: Option<String>,
    /// The access entry's `kubernetes` (`<namespace>/service/<name>:<port>`), when it has one.
    kubernetes: Option<String>,
    /// The access entry's `aws_ssm` (`<instance>[/<host>]:<port>`), when it has one.
    aws_ssm: Option<String>,
    /// The access entry's `gcp_iap` (`<zone>/<instance>:<port>`), when it has one.
    gcp_iap: Option<String>,
}

/// The IAP forward of `user_web_open` (job-3ie8): the person's `gcpIap` (else the entry's), with the project the person
/// gave or the first linked project of the account on this core.
fn choose_iap(code: &'static str, given: Option<&UserIap>, entry: Option<&str>, account_project: impl FnOnce() -> Option<String>) -> Result<Option<partnerit_web_tools::WebIap>, ApiError> {
    let bad = |d: &str| error(code, "bad_gcp_iap", d.to_string());
    let mut i = match (given, entry) {
        (Some(g), _) => {
            if g.zone.trim().is_empty() || g.instance.trim().is_empty() || g.port == 0 {
                return Err(bad("An IAP forward needs the zone, the instance's name and the port."));
            }
            let project = g.project.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string).unwrap_or_default();
            partnerit_web_tools::WebIap { project, zone: g.zone.trim().to_string(), instance: g.instance.trim().to_string(), port: g.port }
        }
        (None, Some(e)) => partnerit_web_tools::WebIap::from_entry("", e).ok_or_else(|| bad(&format!("The access entry's forward '{e}' is not <zone>/<instance>:<port>.")))?,
        (None, None) => return Ok(None),
    };
    if i.project.is_empty() {
        i.project = account_project().ok_or_else(|| error(code, "no_project", "No Google Cloud project of this core is linked to this account: link one in Systems, or name the project."))?;
    }
    Ok(Some(i))
}

/// The Session Manager forward of `user_web_open` (job-m9st): the person's `awsSsm` (else the entry's), with the profile
/// the person gave or the first linked profile of the account on this core.
fn choose_ssm(code: &'static str, given: Option<&UserSsm>, entry: Option<&str>, account_profile: impl FnOnce() -> Option<String>) -> Result<Option<partnerit_web_tools::WebSsm>, ApiError> {
    let bad = |d: &str| error(code, "bad_aws_ssm", d.to_string());
    let some = |v: &Option<String>| v.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
    let mut s = match (given, entry) {
        (Some(g), _) => {
            if g.target.trim().is_empty() || g.port == 0 {
                return Err(bad("A Session Manager forward needs the instance id and the port."));
            }
            partnerit_web_tools::WebSsm { profile: some(&g.profile).unwrap_or_default(), target: g.target.trim().to_string(), port: g.port, remote_host: some(&g.remote_host) }
        }
        (None, Some(e)) => partnerit_web_tools::WebSsm::from_entry("", e).ok_or_else(|| bad(&format!("The access entry's forward '{e}' is not <instance>:<port> or <instance>/<host>:<port>.")))?,
        (None, None) => return Ok(None),
    };
    if s.profile.is_empty() {
        s.profile = account_profile().ok_or_else(|| error(code, "no_profile", "No AWS profile of this core is linked to this account: link one in Systems, or name the profile."))?;
    }
    Ok(Some(s))
}

/// The forward of `user_web_open`: the person's `kubernetes` (else the entry's), with the context the person gave or the
/// first linked context of the cluster `cluster` on this core.
fn choose_kube(code: &'static str, given: Option<&UserKube>, entry: Option<&str>, cluster_context: impl FnOnce() -> Option<String>) -> Result<Option<partnerit_web_tools::WebKube>, ApiError> {
    let bad = |d: &str| error(code, "bad_kubernetes", d.to_string());
    let mut k = match (given, entry) {
        (Some(g), _) => {
            let some = |v: &Option<String>| v.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
            let (service, pod) = (some(&g.service), some(&g.pod));
            if service.is_some() == pod.is_some() || g.namespace.trim().is_empty() || g.port == 0 {
                return Err(bad("A forward needs a namespace, exactly one of a service and a pod, and its port."));
            }
            partnerit_web_tools::WebKube { context: some(&g.context).unwrap_or_default(), kubeconfig: some(&g.kubeconfig), namespace: g.namespace.trim().to_string(), service, pod, port: g.port }
        }
        (None, Some(e)) => partnerit_web_tools::WebKube::from_entry("", e).ok_or_else(|| bad(&format!("The access entry's forward '{e}' is not <namespace>/service/<name>:<port>.")))?,
        (None, None) => return Ok(None),
    };
    if k.context.is_empty() {
        k.context = cluster_context().ok_or_else(|| error(code, "no_context", "No context of this core is linked to this cluster: link one in Systems, or name the context."))?;
    }
    Ok(Some(k))
}

/// The tunnel of `user_web_open`: the person's `via` (else the entry's) and `viaTo`.
fn choose_via(code: &'static str, given: Option<&str>, entry_via: Option<&str>, to: Option<&str>) -> Result<Option<partnerit_web_tools::WebVia>, ApiError> {
    let text = given.map(str::trim).filter(|v| !v.is_empty()).or(entry_via.map(str::trim).filter(|v| !v.is_empty()));
    let Some(text) = text else { return Ok(None) };
    let mut via = partnerit_web_tools::WebVia::parse(text).ok_or_else(|| error(code, "bad_via", format!("The SSH host to tunnel through must be account@host[:port], not '{text}'.")))?;
    via.to = to.map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
    Ok(Some(via))
}

fn error(code: &'static str, kind: &str, detail: impl Into<String>) -> ApiError {
    ApiError::with(code, json!({ "kind": kind, "detail": detail.into() }))
}

/// The address from the arguments and the entry's URL (already looked up): the person's own value wins. Only http and
/// https, and no secret in it (a token in a query).
fn choose_url(code: &'static str, given: Option<&str>, entry_url: Option<&str>) -> Result<String, ApiError> {
    let url = given
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .or(entry_url.map(str::trim).filter(|u| !u.is_empty()))
        .ok_or_else(|| error(code, "no_url", "No address: name one, or choose a web access entry that has one."))?
        .to_string();
    let ok = origin_of(&url).is_some_and(|o| o.starts_with("http://") || o.starts_with("https://"));
    if !ok {
        return Err(error(code, "bad_url", format!("Only http and https addresses are opened (got '{}').", origin_and_path(&url))));
    }
    if let Some(found) = partnerit_web_tools::guard::text_secret(&url) {
        return Err(error(code, "blocked_secret", format!("The address holds a secret (rule {}); nothing was opened.", found.rule)));
    }
    Ok(url)
}

fn resolve(services: &Arc<Services>, code: &'static str, host_id: Option<&str>, entry: Option<&str>, url: Option<&str>) -> Result<Panel, ApiError> {
    resolve_with(services, code, host_id, entry, url, false)
}

/// [`resolve`]; `forward`: the person gave a `kubernetes` forward, so `hostId` may be a cluster (job-kps7). A cluster's
/// entry with a forward is allowed too.
/// A cloud account is allowed the same way with an `awsSsm` forward or an entry that has one (job-m9st), or a `gcpIap` one
/// (job-3ie8).
fn resolve_with(services: &Arc<Services>, code: &'static str, host_id: Option<&str>, entry: Option<&str>, url: Option<&str>, forward: bool) -> Result<Panel, ApiError> {
    let r = services.require()?;
    let host = match (host_id, &r.systems) {
        (Some(id), Some(reg)) => reg.host(&id.trim().to_ascii_lowercase()),
        _ => None,
    };
    let cluster = host.as_ref().is_some_and(|h| h.kind == partnerit_systems::RecordKind::Cluster);
    let account = host.as_ref().is_some_and(|h| h.kind == partnerit_systems::RecordKind::CloudAccount);
    if let Some(Err(why)) = host.as_ref().filter(|_| !cluster && !account).map(crate::registry::host_only) {
        return Err(error(code, "not_a_host", format!("{why}: no web page is opened for it.")));
    }
    let mut entry_via = None;
    let mut entry_kube = None;
    let mut entry_ssm = None;
    let mut entry_iap = None;
    let entry_url = match entry {
        None => None,
        Some(id) => {
            let (Some(h), Some(kb)) = (&host, &r.kb) else {
                return Err(error(code, "no_entry", "The access entry cannot be read: the host or the knowledge base is not known on this core."));
            };
            let found = kb.access_entries(&h.id, &h.systems, false).into_iter().find(|e| e.protocol == "web" && e.id == id);
            let found = found.ok_or_else(|| error(code, "no_entry", format!("Host {} has no web access entry '{id}'.", h.short_id())))?;
            entry_via = found.via.clone();
            entry_kube = found.kubernetes.clone();
            entry_ssm = found.aws_ssm.clone();
            entry_iap = found.gcp_iap.clone();
            found.url
        }
    };
    if cluster && !forward && entry_kube.is_none() {
        let why = host.as_ref().map(|h| format!("{} is a cluster", h.short_id())).unwrap_or_default();
        return Err(error(code, "not_a_host", format!("{why}: a page inside it is opened with a forward to its service.")));
    }
    if account && !forward && entry_ssm.is_none() && entry_iap.is_none() {
        let why = host.as_ref().map(|h| format!("{} is a cloud account", h.short_id())).unwrap_or_default();
        return Err(error(code, "not_a_host", format!("{why}: a page on one of its private hosts is opened with a Session Manager or IAP forward to the instance.")));
    }
    let url = choose_url(code, url, entry_url.as_deref())?;
    Ok(Panel {
        url,
        host_id: host.as_ref().map(|h| h.id.clone()).or_else(|| host_id.map(str::to_string)),
        entry: entry.map(str::to_string),
        label: host.and_then(|h| h.shown_name().map(str::to_string)),
        via: entry_via,
        kubernetes: entry_kube,
        aws_ssm: entry_ssm,
        gcp_iap: entry_iap,
    })
}

/// Whether the window of link `link` runs on this core's computer.
fn local_window(services: &Services, link: Option<u64>) -> bool {
    matches!(services.link().place_for(link), LinkPlace::Local { .. })
}

/// `user_web_open`: see the module.
pub async fn user_web_open(services: &Arc<Services>, link: Option<u64>, a: UserWebOpen) -> Result<UserWebOpened, ApiError> {
    const CODE: &str = "user_web_open_failed";
    let panel = resolve_with(services, CODE, a.host_id.as_deref(), a.entry.as_deref(), a.url.as_deref(), a.kubernetes.is_some() || a.aws_ssm.is_some() || a.gcp_iap.is_some())?;
    let r = services.require()?;
    let cluster_context = || {
        let (layer, id) = (r.knowledge.clone()?, panel.host_id.clone()?);
        let cluster = r.systems.as_ref()?.host(&id)?;
        layer.linked_contexts_of(&cluster).into_iter().next().map(|l| l.context)
    };
    let account_profile = || {
        let (layer, id) = (r.knowledge.clone()?, panel.host_id.clone()?);
        let account = r.systems.as_ref()?.host(&id)?;
        layer.linked_profiles_of(&account).into_iter().next().map(|l| l.profile)
    };
    // Only the account's Google Cloud bindings: their profile is the project id (job-ip5j).
    let account_project = || {
        let (layer, id) = (r.knowledge.clone()?, panel.host_id.clone()?);
        let account = r.systems.as_ref()?.host(&id)?;
        layer.linked_profiles_of(&account).into_iter().find(|l| l.provider == "gcp").map(|l| l.profile)
    };
    let via_given = a.via.as_deref().is_some_and(|v| !v.trim().is_empty());
    // The person's own choice of a way wins over the entry's; two ways the person gave are refused.
    if a.gcp_iap.is_some() && (a.kubernetes.is_some() || a.aws_ssm.is_some() || via_given) {
        return Err(error(CODE, "bad_gcp_iap", "A panel is reached through one way only: an SSH host, a Kubernetes cluster, AWS Session Manager or Google Cloud IAP."));
    }
    let gcp_iap = choose_iap(CODE, a.gcp_iap.as_ref(), if a.kubernetes.is_some() || a.aws_ssm.is_some() || via_given { None } else { panel.gcp_iap.as_deref() }, account_project)?;
    if a.aws_ssm.is_some() && (a.kubernetes.is_some() || a.via.as_deref().is_some_and(|v| !v.trim().is_empty())) {
        return Err(error(CODE, "bad_aws_ssm", "A panel is reached through one way only: an SSH host, a Kubernetes cluster or AWS Session Manager."));
    }
    let aws_ssm = if gcp_iap.is_some() { None } else { choose_ssm(CODE, a.aws_ssm.as_ref(), if a.kubernetes.is_some() { None } else { panel.aws_ssm.as_deref() }, account_profile)? };
    let kubernetes = if aws_ssm.is_some() || gcp_iap.is_some() { None } else { choose_kube(CODE, a.kubernetes.as_ref(), panel.kubernetes.as_deref(), cluster_context)? };
    // A forward replaces the entry's SSH host: the two are two ways to a panel, and the person chose this one.
    let via = if aws_ssm.is_some() || gcp_iap.is_some() {
        None
    } else if kubernetes.is_some() {
        if a.via.as_deref().is_some_and(|v| !v.trim().is_empty()) {
            return Err(error(CODE, "bad_kubernetes", "A panel is reached either through an SSH host or through a Kubernetes cluster, not both."));
        }
        None
    } else {
        choose_via(CODE, a.via.as_deref(), panel.via.as_deref(), a.via_to.as_deref())?
    };
    let started = crate::attempts::begin(services, a.attempt.as_deref(), "web", CODE)?;
    let attempt = started.attempt.clone();
    // A forwarded panel's way in goes on the cluster's record (the knowledge layer finds it from the session), never on a
    // host at the typed address.
    let typed = (panel.host_id.is_none() && kubernetes.is_none() && aws_ssm.is_none() && gcp_iap.is_none()).then(|| panel.url.clone());
    let label = a.label.clone().filter(|l| !l.trim().is_empty()).or(panel.label);
    let opened = r
        .web
        .mgr
        .open_person(PersonOpen { url: panel.url, by: services.user_label(), host_id: panel.host_id, entry: panel.entry, label, attempt: attempt.clone(), via, kubernetes, aws_ssm, gcp_iap })
        .await
        .map_err(|f| crate::attempts::open_failed(&started, CODE, f.kind, &f.message))?;
    if attempt.is_cancelled() {
        r.web.mgr.disconnect_by_user(&opened.session, &services.user_label()).await;
        return Err(crate::attempts::cancelled(CODE));
    }
    started.keep(None);
    if let Some(typed) = typed {
        // A tunnelled panel's way in names its SSH end (`via`), as the session's own connection does (`kb_sources.rs`).
        let via = r.web.mgr.session(&opened.session).and_then(|s| s.tunnel_view()).map(|t| t.through);
        let (me, way) = (Arc::downgrade(services), partnerit_kb_tools::Connection { url: Some(opened.url.clone()), via, ..Default::default() });
        crate::rt::spawn(async move {
            if attempt.ended().await != AttemptState::Succeeded {
                return;
            }
            let _ = crate::rt::spawn_blocking(move || {
                if let Some(services) = me.upgrade() {
                    crate::person_record::record_by_address(&services, "web", &typed, &way);
                }
            })
            .await;
        });
    } else {
        // A panel of a host the person chose: its way in is recorded on that host once the page loaded (job-9joi; the
        // knowledge layer takes the host from the session, `chosen_host`). Before, nothing was recorded.
        let (me, session) = (Arc::downgrade(services), opened.session.clone());
        crate::rt::spawn(async move {
            if attempt.ended().await != AttemptState::Succeeded {
                return;
            }
            let _ = crate::rt::spawn_blocking(move || {
                if let Some(layer) = me.upgrade().and_then(|s| s.running().and_then(|r| r.knowledge.clone())) {
                    layer.record_session_connection("web", &session);
                }
            })
            .await;
        });
    }
    crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    Ok(UserWebOpened { session: opened.session, url: opened.url, placement: opened.placement, external: local_window(services, link) })
}

/// `web_open_external`: see the module.
pub fn web_open_external(services: &Arc<Services>, link: Option<u64>, a: WebOpenExternal) -> Result<serde_json::Value, ApiError> {
    const CODE: &str = "web_open_external_failed";
    if !local_window(services, link) {
        return Err(error(
            CODE,
            "not_local_core",
            "This core runs on another computer: its network position is not the window's. Open the panel in a window tab through this core instead.",
        ));
    }
    let panel = resolve(services, CODE, a.host_id.as_deref(), a.entry.as_deref(), a.url.as_deref())?;
    let r = services.require()?;
    let mut data = json!({ "url": origin_and_path(&panel.url), "origin": origin_of(&panel.url), "opened_by": "user", "by": services.user_label() });
    if let Some(h) = &panel.host_id {
        data["host_id"] = json!(h);
    }
    if let Some(e) = &panel.entry {
        data["entry"] = json!(e);
    }
    let ctx = partnerit_audit::Context { user_id: Some(services.user_label()), ..Default::default() };
    if let Err(e) = r.audit().append(&ctx, partnerit_audit::Event::Unknown { kind: "web_opened_externally".into(), data }) {
        eprintln!("[PartnerIT] the web_opened_externally record could not be written: {e}");
    }
    Ok(json!({ "url": panel.url }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tunnel_is_the_persons_or_the_entrys() {
        let c = "user_web_open_failed";
        assert_eq!(choose_via(c, None, None, Some("localhost:8443")).unwrap(), None, "no tunnel without via");
        let v = choose_via(c, Some(" tester@bastion.example.test:2222 "), Some("other@jump.example.test"), Some("localhost:8443")).unwrap().unwrap();
        assert_eq!((v.target.as_str(), v.port, v.to.as_deref()), ("tester@bastion.example.test", Some(2222), Some("localhost:8443")));
        let v = choose_via(c, Some(""), Some("other@jump.example.test"), None).unwrap().unwrap();
        assert_eq!((v.target.as_str(), v.port, v.to), ("other@jump.example.test", None, None), "the entry's via when the person gave none");
        assert_eq!(choose_via(c, Some("jump.example.test"), None, None).unwrap_err().data["kind"], "bad_via");
    }

    #[test]
    fn the_forward_is_the_persons_or_the_entrys_with_a_linked_context() {
        let c = "user_web_open_failed";
        let given = UserKube { context: None, kubeconfig: None, namespace: "shop".into(), service: Some("grafana".into()), pod: None, port: 3000 };
        assert_eq!(choose_kube(c, None, None, || None).unwrap(), None, "no forward without one");
        let k = choose_kube(c, Some(&given), Some("other/service/x:80"), || Some("k3s-demo".into())).unwrap().unwrap();
        assert_eq!((k.context.as_str(), k.remote()), ("k3s-demo", "shop/service/grafana:3000".to_string()), "the person's forward, the cluster's context");
        let k = choose_kube(c, None, Some("shop/pod/web-0:8080"), || Some("k3s-demo".into())).unwrap().unwrap();
        assert_eq!(k.remote(), "shop/pod/web-0:8080", "the entry's forward when the person gave none");
        let named = UserKube { context: Some("other".into()), ..given.clone() };
        assert_eq!(choose_kube(c, Some(&named), None, || None).unwrap().unwrap().context, "other");
        assert_eq!(choose_kube(c, Some(&given), None, || None).unwrap_err().data["kind"], "no_context");
        let both = UserKube { pod: Some("p".into()), ..given.clone() };
        assert_eq!(choose_kube(c, Some(&both), None, || Some("x".into())).unwrap_err().data["kind"], "bad_kubernetes");
        assert_eq!(choose_kube(c, None, Some("shop/deployment/x:80"), || Some("x".into())).unwrap_err().data["kind"], "bad_kubernetes");
    }

    #[test]
    fn the_iap_forward_is_the_persons_or_the_entrys_with_a_linked_project() {
        let c = "user_web_open_failed";
        let given = UserIap { project: None, zone: "europe-west1-b".into(), instance: "grafana-1".into(), port: 3000 };
        assert_eq!(choose_iap(c, None, None, || None).unwrap(), None, "no forward without one");
        let i = choose_iap(c, Some(&given), Some("europe-west1-c/other:80"), || Some("shop-prod-123".into())).unwrap().unwrap();
        assert_eq!((i.project.as_str(), i.remote()), ("shop-prod-123", "europe-west1-b/grafana-1:3000".to_string()), "the person's forward, the account's project");
        let i = choose_iap(c, None, Some("europe-west1-c/panel-2:8443"), || Some("shop-prod-123".into())).unwrap().unwrap();
        assert_eq!((i.zone.as_str(), i.instance.as_str(), i.port), ("europe-west1-c", "panel-2", 8443), "the entry's forward when the person gave none");
        let named = UserIap { project: Some("other-project".into()), ..given.clone() };
        assert_eq!(choose_iap(c, Some(&named), None, || None).unwrap().unwrap().project, "other-project");
        assert_eq!(choose_iap(c, Some(&given), None, || None).unwrap_err().data["kind"], "no_project");
        let zero = UserIap { port: 0, ..given.clone() };
        assert_eq!(choose_iap(c, Some(&zero), None, || Some("x".into())).unwrap_err().data["kind"], "bad_gcp_iap");
        assert_eq!(choose_iap(c, None, Some("grafana-1:80"), || Some("x".into())).unwrap_err().data["kind"], "bad_gcp_iap");
    }

    #[test]
    fn the_ssm_forward_is_the_persons_or_the_entrys_with_a_linked_profile() {
        let c = "user_web_open_failed";
        let given = UserSsm { profile: None, target: "i-0123456789abcdef0".into(), port: 8080, remote_host: None };
        assert_eq!(choose_ssm(c, None, None, || None).unwrap(), None, "no forward without one");
        let s = choose_ssm(c, Some(&given), Some("i-0123456789abcdef1:80"), || Some("shop-sso".into())).unwrap().unwrap();
        assert_eq!((s.profile.as_str(), s.remote()), ("shop-sso", "i-0123456789abcdef0:8080".to_string()), "the person's forward, the account's profile");
        let s = choose_ssm(c, None, Some("i-0123456789abcdef0/internal-lb.example.test:443"), || Some("shop-sso".into())).unwrap().unwrap();
        assert_eq!((s.remote_host.as_deref(), s.port), (Some("internal-lb.example.test"), 443), "the entry's forward when the person gave none");
        let named = UserSsm { profile: Some("other".into()), ..given.clone() };
        assert_eq!(choose_ssm(c, Some(&named), None, || None).unwrap().unwrap().profile, "other");
        assert_eq!(choose_ssm(c, Some(&given), None, || None).unwrap_err().data["kind"], "no_profile");
        let zero = UserSsm { port: 0, ..given.clone() };
        assert_eq!(choose_ssm(c, Some(&zero), None, || Some("x".into())).unwrap_err().data["kind"], "bad_aws_ssm");
        assert_eq!(choose_ssm(c, None, Some("host.example.test:80"), || Some("x".into())).unwrap_err().data["kind"], "bad_aws_ssm");
    }

    #[test]
    fn the_panel_address_is_the_persons_or_the_entrys_and_only_http() {
        let c = "user_web_open_failed";
        assert_eq!(choose_url(c, None, Some("https://pve.example.test:8006/")).unwrap(), "https://pve.example.test:8006/");
        assert_eq!(choose_url(c, Some(" https://other.example.test/ "), Some("https://pve.example.test:8006/")).unwrap(), "https://other.example.test/");
        assert_eq!(choose_url(c, Some(""), Some("https://pve.example.test/")).unwrap(), "https://pve.example.test/", "an empty value is no value");
        assert_eq!(choose_url(c, None, None).unwrap_err().data["kind"], "no_url");
        assert_eq!(choose_url(c, Some("file:///etc/passwd"), None).unwrap_err().data["kind"], "bad_url");
        assert_eq!(choose_url(c, Some("javascript:alert(1)"), None).unwrap_err().data["kind"], "bad_url");
        let e = choose_url(c, Some("https://panel.example.test/?token=ghp_FAKEfakeFAKEfakeFAKEfakeFAKEfake0000"), None).unwrap_err();
        assert_eq!(e.data["kind"], "blocked_secret");
        assert!(!e.data["detail"].as_str().unwrap().contains("ghp_"), "the refusal never quotes the secret");
    }
}
