//! The person's own RDP and VNC sessions on the services' side (design job-w646.1, sections 6.2 and 10; job-w646.5):
//! the commands `user_rdp_open` and `user_vnc_open`. The custody, the hand-over and the agents' refusals are in the
//! managers (`partnerit_rdp_tools::RdpManager::open_person`, `partnerit_vnc_tools::VncManager::open_person`); the rows
//! of the sessions panel carry `person` for these sessions as for SSH's (`sessions.rs`), and `session_take_back` takes
//! `kind` `rdp` or `vnc`.
//!
//! No password passes through these commands: the certificate question and the password (RDP), the VNC password and
//! the tunnel's SSH questions are the window's usual questions (`rdp_prompts_pending`, `vnc_prompts_pending`,
//! `ssh_prompts`), answered there and sent by the core straight to the client.
//!
//! # `user_rdp_open`
//!
//! Arguments (camelCase): `{hostId?, entry?, shown?, address?, port?, account?, domain?, entra?, deviceName?, expectFingerprints?, label?, attempt?}`.
//! - `hostId` + `entry`: the target comes from that `rdp` access entry of the host (its address, else the host's
//!   newest recorded address; its port, else 3389; its account and domain); `address`, `port`, `account` and `domain`
//!   given as well override the entry's. `shown` is the entry as the dialog showed it: another one now is refused
//!   (`person_entry.rs`), here and in `user_vnc_open`.
//! - Without `entry`: `address` and `account` are required, `port` defaults to 3389.
//! - `expectFingerprints` (`SHA256:<lower-case hex>`, the registry's form of a certificate): the certificate the
//!   server should present; without them a `hostId` of this core's registry gives that host's RDP certificates. Another
//!   certificate is a warning (`hostDiffers`), never a refusal.
//! - `label`: the name part of `user-<label>`; default: the registry's machine name of `hostId`, else the address.
//! - `entra: true`: the person signs in with a Microsoft Entra account in the window (the `entra` question of
//!   `rdp_prompts.rs`) instead of a password. `account` is then `user@example.com` and `domain` has to be absent; an
//!   entry's domain is ignored. `deviceName` is the computer's host name (or device id) in Microsoft Entra; without it the
//!   address is used, which an IP address or a tunnel's local address cannot be (`entra_device_name_needed`).
//!   `deviceName` without `entra` is refused.
//!
//! - `attempt`: names the attempt for `user_open_cancel` (`attempts.rs`).
//!
//! The command returns when the desktop is connected (the person answers the questions meanwhile):
//! `{session, target, serverName, width, height, certificateFingerprint, hostDiffers, notes}`; then the page opens the
//! view with `rdp_view_open({name: session})`, which starts with `control: "user"`. Errors: `user_rdp_open_failed`
//! with `{kind, detail}`; `kind` is `no_address`, `no_account`, `no_entry`, `entry_changed`, `needs_confirmation`, `usage`, or the connection's own kind
//! (`connect_failed`, `connect_timed_out`, `cancelled`, `no_operator_window`, `drive_failed`, `entra_required`: the server takes only Entra accounts, and
//! the codes of `partnerit_rdp::entra::EntraError`, all beginning with `entra_`).
//!
//! # `user_vnc_open`
//!
//! Arguments: `{hostId?, entry?, shown?, address?, port?, display?, via?, account?, label?, attempt?}`.
//! - `hostId` + `entry`: from that `vnc` access entry (address, else the host's newest recorded address; port or
//!   display, else 5900; `via`); given fields override the entry's.
//! - `via`: `account@host[:port]` of an SSH host to tunnel through (the entry's form); the VNC address is then as that
//!   host sees it (default `localhost`). Without `via` the core connects directly to the address (the owner's decision
//!   5 of 2026-12-15): not encrypted unless it is loopback; the window shows the warning.
//! - `account`: only for an Apple Remote Desktop server that asks for a macOS account.
//!
//! Returns when connected: `{session, target, route, encrypted, serverName, width, height, security, notes}`; then
//! `vnc_view_open({name: session})`. Errors: `user_vnc_open_failed` with `{kind, detail}` (`no_address`, `no_entry`,
//! `entry_changed`, `needs_confirmation`,
//! `bad_via`, `usage`, `no_tunnel`, `connect_failed`, `connect_timed_out`, `authentication_failed`, `cancelled`,
//! `no_operator_window`, or the tunnel's `forward_failed`, `forward_timed_out`).
//!
//! # Recording the host
//!
//! After the connection, the knowledge layer records the session's way in (an access entry from the connection
//! source) on the host it can tell from the session (the RDP certificate, a VNC tunnel's SSH host key), as after an
//! agent's connect: a machine whose key or certificate nobody has is a new host. A VNC server that is not on the tunnel's
//! SSH host has no key; without a `hostId` its host is the one at the typed address (`person_record.rs`). A failed or
//! cancelled connection records nothing.

use crate::error::ApiError;
use crate::person_entry::Shown;
use crate::services::Services;
use partnerit_feed::partnerit_systems::{FingerprintKind, Host};
use partnerit_rdp_tools::PersonOpen as RdpPersonOpen;
use partnerit_vnc_tools::{PersonOpen as VncPersonOpen, Via};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

/// The arguments of `user_rdp_open`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserRdpOpen {
    pub host_id: Option<String>,
    /// The id of an `rdp` access entry of `host_id`.
    pub entry: Option<String>,
    /// The entry as the dialog showed it (`person_entry.rs`).
    pub shown: Option<Shown>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub account: Option<String>,
    pub domain: Option<String>,
    /// Sign in with a Microsoft Entra account.
    #[serde(default)]
    pub entra: bool,
    /// The computer's name in Microsoft Entra.
    pub device_name: Option<String>,
    #[serde(default)]
    pub expect_fingerprints: Vec<String>,
    pub label: Option<String>,
    pub attempt: Option<String>,
}

/// The result of `user_rdp_open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserRdpOpened {
    pub session: String,
    pub target: String,
    pub server_name: Option<String>,
    pub width: u16,
    pub height: u16,
    pub certificate_fingerprint: String,
    pub host_differs: bool,
    pub notes: Vec<String>,
}

/// The arguments of `user_vnc_open`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserVncOpen {
    pub host_id: Option<String>,
    /// The id of a `vnc` access entry of `host_id`.
    pub entry: Option<String>,
    /// The entry as the dialog showed it (`person_entry.rs`).
    pub shown: Option<Shown>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub display: Option<u8>,
    /// `account@host[:port]` of the SSH host to tunnel through.
    pub via: Option<String>,
    pub account: Option<String>,
    pub label: Option<String>,
    pub attempt: Option<String>,
}

/// The result of `user_vnc_open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserVncOpened {
    pub session: String,
    pub target: String,
    /// `direct (loopback)`, `direct (not encrypted)` or `ssh tunnel through <account@host:port>`.
    pub route: String,
    pub encrypted: bool,
    pub server_name: String,
    pub width: u16,
    pub height: u16,
    /// `None`, `VNC authentication` or `Apple Remote Desktop`.
    pub security: String,
    pub notes: Vec<String>,
}

fn failed(command: &'static str, kind: &str, detail: impl Into<String>) -> ApiError {
    let code = if command == "user_rdp_open" { "user_rdp_open_failed" } else { "user_vnc_open_failed" };
    ApiError::with(code, json!({ "kind": kind, "detail": detail.into() }))
}

/// The fields of the access entry the arguments named.
#[derive(Debug, Clone, Default)]
struct EntryTarget {
    address: Option<String>,
    port: Option<i64>,
    display: Option<i64>,
    account: Option<String>,
    domain: Option<String>,
    via: Option<String>,
}

/// The host's newest recorded address (the registry keeps them as `host:port` of SSH connects: only the host part).
fn recorded_address(host: Option<&Host>) -> Option<String> {
    let r = host?.addresses.iter().max_by(|x, y| x.last_seen.cmp(&y.last_seen))?;
    Some(partnerit_kb_tools::sources::host_part(&r.address).unwrap_or_else(|| r.address.clone()))
}

/// The registry host of `host_id` and the access entry `entry` of `protocol` on it.
fn host_and_entry(services: &Arc<Services>, command: &'static str, protocol: &str, host_id: Option<&str>, entry: Option<&str>, shown: Option<&Shown>) -> Result<(Option<Host>, Option<EntryTarget>), ApiError> {
    let r = services.require_login()?;
    let host = match (host_id, &r.systems) {
        (Some(id), Some(reg)) => reg.host(&id.trim().to_ascii_lowercase()),
        _ => None,
    };
    if let Some(Err(why)) = host.as_ref().map(crate::registry::host_only) {
        return Err(failed(command, "not_a_host", format!("{why}: no session is opened to it.")));
    }
    let Some(id) = entry else { return Ok((host, None)) };
    let code = if command == "user_rdp_open" { "user_rdp_open_failed" } else { "user_vnc_open_failed" };
    let e = crate::person_entry::read(code, protocol, host.as_ref(), r.kb.as_deref(), id, shown)?;
    let t = EntryTarget { address: e.address, port: e.port, display: e.display, account: e.account, domain: e.domain, via: e.via };
    Ok((host, Some(t)))
}

fn given(v: &Option<String>) -> Option<String> {
    v.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// The RDP target from the arguments, the entry and the host (see the module).
fn rdp_open(a: &UserRdpOpen, host: Option<&Host>, entry: Option<&EntryTarget>, by: String) -> Result<RdpPersonOpen, ApiError> {
    const C: &str = "user_rdp_open";
    let address = given(&a.address)
        .or_else(|| entry.and_then(|e| e.address.clone()))
        .or_else(|| recorded_address(host))
        .ok_or_else(|| failed(C, "no_address", "No address: name one, or choose an access entry that has one."))?;
    let account = given(&a.account).or_else(|| entry.and_then(|e| e.account.clone())).ok_or_else(|| failed(C, "no_account", "No account: name the account to sign in with."))?;
    // The dialog shows the entry's domain and sends the field as the person left it: empty is no domain.
    let domain = given(&a.domain).or_else(|| entry.filter(|_| a.shown.is_none() && !a.entra).and_then(|e| e.domain.clone()));
    let device_name = given(&a.device_name);
    if device_name.is_some() && !a.entra {
        return Err(failed(C, "usage", "A device name goes only with a Microsoft Entra sign-in."));
    }
    // The registry's recorded port is SSH's: never a default for RDP.
    let port = a.port.map(i64::from).or_else(|| entry.and_then(|e| e.port));
    let of_host = |device: bool| -> Vec<String> {
        let all = host.map(|h| h.fingerprints.as_slice()).unwrap_or_default();
        all.iter().filter(|f| f.kind == FingerprintKind::RdpCertificate && f.is_entra_device() == device).map(|f| f.value.clone()).collect()
    };
    let expect_devices = of_host(true);
    let expect = if a.expect_fingerprints.is_empty() {
        of_host(false)
    } else {
        // The window sends what the record holds, without its kinds.
        a.expect_fingerprints.iter().filter(|f| !expect_devices.contains(f)).cloned().collect()
    };
    let label = given(&a.label).or_else(|| host.and_then(|h| h.shown_name().map(str::to_string)));
    Ok(RdpPersonOpen { host: address, port, account, domain, entra: a.entra, device_name, by, host_id: host.map(|h| h.id.clone()), label, expect, expect_devices, attempt: Default::default() })
}

/// `account@host[:port]` as a tunnel's SSH end.
fn parse_via(v: &str) -> Option<Via> {
    let v = v.trim();
    let (account, hostport) = v.split_once('@')?;
    if account.is_empty() || hostport.is_empty() {
        return None;
    }
    // A port only after the host: `host:22`, `[v6]:22`; a bare IPv6 address has several colons and no port.
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if (!h.contains(':') || (h.starts_with('[') && h.ends_with(']'))) && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p.parse::<i64>().ok()?)),
        _ => (hostport, None),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| Via { target: format!("{account}@{host}"), port })
}

/// The VNC target from the arguments, the entry and the host (see the module).
fn vnc_open(a: &UserVncOpen, host: Option<&Host>, entry: Option<&EntryTarget>, by: String) -> Result<VncPersonOpen, ApiError> {
    const C: &str = "user_vnc_open";
    let via_text = given(&a.via).or_else(|| entry.and_then(|e| e.via.clone()));
    let via = match &via_text {
        None => None,
        Some(t) => Some(parse_via(t).ok_or_else(|| failed(C, "bad_via", format!("The SSH host to tunnel through must be account@host[:port], not '{t}'.")))?),
    };
    let address = given(&a.address).or_else(|| entry.and_then(|e| e.address.clone())).or_else(|| if via.is_some() { None } else { recorded_address(host) });
    if address.is_none() && via.is_none() {
        return Err(failed(C, "no_address", "No address: name one, or choose an access entry that has one."));
    }
    // The person's port or display wins over the entry's; one of the two.
    let (port, display) = match (a.port, a.display) {
        (Some(p), _) => (Some(i64::from(p)), None),
        (None, Some(d)) => (None, Some(i64::from(d))),
        (None, None) => match entry {
            Some(e) if e.port.is_some() => (e.port, None),
            Some(e) => (None, e.display),
            None => (None, None),
        },
    };
    let label = given(&a.label).or_else(|| host.and_then(|h| h.shown_name().map(str::to_string)));
    Ok(VncPersonOpen { host: address, port, display, via, account: given(&a.account), by, host_id: host.map(|h| h.id.clone()), label, attempt: Default::default() })
}

/// The knowledge layer records the way in of a person session (see the module), off the command's task.
fn record_connection(services: &Arc<Services>, protocol: &'static str, session: &str) {
    let Some(layer) = services.running().and_then(|r| r.knowledge.clone()) else { return };
    let session = session.to_string();
    crate::rt::spawn_blocking(move || layer.record_session_connection(protocol, &session));
}

/// As [`record_connection`]; a VNC server the person `typed` the address of, and whose machine no key identifies, is
/// recorded by that address. With a tunnel to the SSH host itself the address is a loopback one, and the tunnel's host key
/// tells the machine.
fn record_vnc(services: &Arc<Services>, session: &str, typed: Option<String>) {
    let Some(typed) = typed.filter(|t| !partnerit_kb_tools::sources::is_loopback(t)) else { return record_connection(services, "vnc", session) };
    let services = services.clone();
    let session = session.to_string();
    crate::rt::spawn_blocking(move || {
        let Some(layer) = services.running().and_then(|r| r.knowledge.clone()) else { return };
        let Some(way) = layer.connection_of("vnc", &session) else { return };
        crate::person_record::record_by_address(&services, "vnc", &typed, &way);
    });
}

/// `user_rdp_open`: see the module.
pub async fn user_rdp_open(services: &Arc<Services>, a: UserRdpOpen) -> Result<UserRdpOpened, ApiError> {
    // The gate first, as for an agent's connect: without a valid login nothing new starts.
    let r = services.require_login()?;
    let (host, entry) = host_and_entry(services, "user_rdp_open", "rdp", a.host_id.as_deref(), a.entry.as_deref(), a.shown.as_ref())?;
    let mut open = rdp_open(&a, host.as_ref(), entry.as_ref(), services.user_label())?;
    let started = crate::attempts::begin(services, a.attempt.as_deref(), "rdp", "user_rdp_open_failed")?;
    open.attempt = started.attempt.clone();
    let opened = r.rdp.mgr.open_person(open).await.map_err(|f| crate::attempts::open_failed(&started, "user_rdp_open_failed", f.kind, &f.message))?;
    started.keep(None);
    crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    record_connection(services, "rdp", &opened.session);
    Ok(UserRdpOpened {
        session: opened.session,
        target: opened.target,
        server_name: opened.server_name,
        width: opened.desktop.0,
        height: opened.desktop.1,
        certificate_fingerprint: opened.certificate_fingerprint,
        host_differs: opened.host_differs,
        notes: opened.notes,
    })
}

/// `user_vnc_open`: see the module.
pub async fn user_vnc_open(services: &Arc<Services>, a: UserVncOpen) -> Result<UserVncOpened, ApiError> {
    // The gate first, as for an agent's connect: without a valid login nothing new starts.
    let r = services.require_login()?;
    let (host, entry) = host_and_entry(services, "user_vnc_open", "vnc", a.host_id.as_deref(), a.entry.as_deref(), a.shown.as_ref())?;
    let mut open = vnc_open(&a, host.as_ref(), entry.as_ref(), services.user_label())?;
    let started = crate::attempts::begin(services, a.attempt.as_deref(), "vnc", "user_vnc_open_failed")?;
    open.attempt = started.attempt.clone();
    let typed = open.host.clone().filter(|_| host.is_none());
    let opened = r.vnc.mgr.open_person(open).await.map_err(|f| crate::attempts::open_failed(&started, "user_vnc_open_failed", f.kind, &f.message))?;
    started.keep(None);
    crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    record_vnc(services, &opened.session, typed);
    Ok(UserVncOpened {
        session: opened.session,
        target: opened.target,
        route: opened.route,
        encrypted: opened.encrypted,
        server_name: opened.server_name,
        width: opened.desktop.0,
        height: opened.desktop.1,
        security: opened.security.to_string(),
        notes: opened.notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rdp_target_comes_from_the_arguments_and_the_entry() {
        let a = UserRdpOpen { address: Some("10.0.5.7".into()), account: Some("tester".into()), ..Default::default() };
        let o = rdp_open(&a, None, None, "user-test".into()).unwrap();
        assert_eq!((o.host.as_str(), o.port, o.account.as_str(), o.domain.as_deref(), o.by.as_str()), ("10.0.5.7", None, "tester", None, "user-test"));
        assert_eq!(rdp_open(&UserRdpOpen { address: Some("10.0.5.7".into()), ..Default::default() }, None, None, String::new()).unwrap_err().data["kind"], "no_account");
        assert_eq!(rdp_open(&UserRdpOpen::default(), None, None, String::new()).unwrap_err().data["kind"], "no_address");
        let entry = EntryTarget { address: Some("win01.example.test".into()), port: Some(3390), account: Some("admin".into()), domain: Some("EXAMPLE".into()), ..Default::default() };
        let o = rdp_open(&UserRdpOpen::default(), None, Some(&entry), String::new()).unwrap();
        assert_eq!((o.host.as_str(), o.port, o.account.as_str(), o.domain.as_deref()), ("win01.example.test", Some(3390), "admin", Some("EXAMPLE")));
        let a = UserRdpOpen { port: Some(3389), account: Some("other".into()), expect_fingerprints: vec!["SHA256:ab".into()], ..Default::default() };
        let o = rdp_open(&a, None, Some(&entry), String::new()).unwrap();
        assert_eq!((o.port, o.account.as_str(), o.expect.clone()), (Some(3389), "other", vec!["SHA256:ab".to_string()]), "the person's values win");
        assert!(!o.entra && o.device_name.is_none());
        // The record's Entra device is compared with a device only, also when the window sends all of the record's fingerprints.
        let dir = tempfile::tempdir().unwrap();
        let fp = |algorithm: &str, value: &str| partnerit_feed::partnerit_systems::Fingerprint::new(FingerprintKind::RdpCertificate, algorithm, value).unwrap();
        let seen = partnerit_feed::partnerit_systems::Evidence::new("win01.example.test", 3390, Some("WIN01"), vec![fp("x509", "SHA256:aa"), fp("entra-device", "SHA256:bb")]);
        let host = partnerit_feed::partnerit_systems::Registry::open(dir.path()).unwrap().create_host(&seen).unwrap();
        for sent in [vec![], vec!["SHA256:aa".to_string(), "SHA256:bb".to_string()]] {
            let a = UserRdpOpen { expect_fingerprints: sent, ..Default::default() };
            let o = rdp_open(&a, Some(&host), Some(&entry), String::new()).unwrap();
            assert_eq!((o.expect, o.expect_devices), (vec!["SHA256:aa".to_string()], vec!["SHA256:bb".to_string()]));
        }
        let a: UserRdpOpen = serde_json::from_str(r#"{"account":"tester@example.test","entra":true,"deviceName":" srv01 "}"#).unwrap();
        let o = rdp_open(&a, None, Some(&entry), String::new()).unwrap();
        assert_eq!((o.entra, o.device_name.as_deref(), o.domain), (true, Some("srv01"), None), "an Entra account has no Windows domain");
        let a = UserRdpOpen { entra: false, ..a };
        assert_eq!(rdp_open(&a, None, Some(&entry), String::new()).unwrap_err().data["kind"], "usage");
    }

    #[test]
    fn the_vnc_target_comes_from_the_arguments_and_the_entry() {
        let a = UserVncOpen { address: Some("192.0.2.10".into()), display: Some(1), ..Default::default() };
        let o = vnc_open(&a, None, None, String::new()).unwrap();
        assert_eq!((o.host.as_deref(), o.port, o.display, o.via.is_none()), (Some("192.0.2.10"), None, Some(1), true), "a direct address is allowed (the owner's decision 5)");
        assert_eq!(vnc_open(&UserVncOpen::default(), None, None, String::new()).unwrap_err().data["kind"], "no_address");
        let a = UserVncOpen { via: Some("tester@jump.example.test:2222".into()), ..Default::default() };
        let o = vnc_open(&a, None, None, String::new()).unwrap();
        let v = o.via.unwrap();
        assert_eq!((o.host, v.target.as_str(), v.port), (None, "tester@jump.example.test", Some(2222)), "with `via` the address defaults to localhost in the manager");
        assert_eq!(vnc_open(&UserVncOpen { via: Some("jump".into()), ..Default::default() }, None, None, String::new()).unwrap_err().data["kind"], "bad_via");
        let entry = EntryTarget { address: Some("localhost".into()), display: Some(2), via: Some("tester@10.0.5.7:22".into()), ..Default::default() };
        let o = vnc_open(&UserVncOpen::default(), None, Some(&entry), String::new()).unwrap();
        assert_eq!((o.host.as_deref(), o.port, o.display, o.via.as_ref().map(|v| v.target.as_str())), (Some("localhost"), None, Some(2), Some("tester@10.0.5.7")));
        let o = vnc_open(&UserVncOpen { port: Some(5905), ..Default::default() }, None, Some(&entry), String::new()).unwrap();
        assert_eq!((o.port, o.display), (Some(5905), None), "the person's port wins over the entry's display");
    }

    #[test]
    fn a_tunnel_end_is_account_at_host_and_an_optional_port() {
        let v = parse_via("tester@[2001:db8::5]:22").unwrap();
        assert_eq!((v.target.as_str(), v.port), ("tester@2001:db8::5", Some(22)));
        let v = parse_via("tester@2001:db8::5").unwrap();
        assert_eq!((v.target.as_str(), v.port), ("tester@2001:db8::5", None));
        assert!(parse_via("@host").is_none() && parse_via("tester@").is_none() && parse_via("host:22").is_none());
    }
}
