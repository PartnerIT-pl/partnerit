//! The person's own web sessions on the services' side (design job-w646.1, sections 4, 6.2 and 10; job-w646.6): the
//! commands `user_web_open` and `web_open_external`.
//!
//! # `user_web_open`
//!
//! Arguments (camelCase, as the page writes them): `{hostId?, entry?, url?, label?, attempt?, via?, viaTo?}`.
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
    let r = services.require()?;
    let host = match (host_id, &r.systems) {
        (Some(id), Some(reg)) => reg.host(&id.trim().to_ascii_lowercase()),
        _ => None,
    };
    if let Some(Err(why)) = host.as_ref().map(crate::registry::host_only) {
        return Err(error(code, "not_a_host", format!("{why}: no web page is opened for it.")));
    }
    let mut entry_via = None;
    let entry_url = match entry {
        None => None,
        Some(id) => {
            let (Some(h), Some(kb)) = (&host, &r.kb) else {
                return Err(error(code, "no_entry", "The access entry cannot be read: the host or the knowledge base is not known on this core."));
            };
            let found = kb.access_entries(&h.id, &h.systems, false).into_iter().find(|e| e.protocol == "web" && e.id == id);
            let found = found.ok_or_else(|| error(code, "no_entry", format!("Host {} has no web access entry '{id}'.", h.short_id())))?;
            entry_via = found.via.clone();
            found.url
        }
    };
    let url = choose_url(code, url, entry_url.as_deref())?;
    Ok(Panel {
        url,
        host_id: host.as_ref().map(|h| h.id.clone()).or_else(|| host_id.map(str::to_string)),
        entry: entry.map(str::to_string),
        label: host.and_then(|h| h.shown_name().map(str::to_string)),
        via: entry_via,
    })
}

/// Whether the window of link `link` runs on this core's computer.
fn local_window(services: &Services, link: Option<u64>) -> bool {
    matches!(services.link().place_for(link), LinkPlace::Local { .. })
}

/// `user_web_open`: see the module.
pub async fn user_web_open(services: &Arc<Services>, link: Option<u64>, a: UserWebOpen) -> Result<UserWebOpened, ApiError> {
    const CODE: &str = "user_web_open_failed";
    let panel = resolve(services, CODE, a.host_id.as_deref(), a.entry.as_deref(), a.url.as_deref())?;
    let via = choose_via(CODE, a.via.as_deref(), panel.via.as_deref(), a.via_to.as_deref())?;
    let r = services.require()?;
    let started = crate::attempts::begin(services, a.attempt.as_deref(), "web", CODE)?;
    let attempt = started.attempt.clone();
    let typed = panel.host_id.is_none().then(|| panel.url.clone());
    let label = a.label.clone().filter(|l| !l.trim().is_empty()).or(panel.label);
    let opened = r
        .web
        .mgr
        .open_person(PersonOpen { url: panel.url, by: services.user_label(), host_id: panel.host_id, entry: panel.entry, label, attempt: attempt.clone(), via })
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
