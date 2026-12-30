//! The person's own SSH sessions on the services' side (design job-w646.1, sections 5, 6.2 and 10; job-w646.3): the
//! command `user_ssh_open` and what is recorded when such a session logs in or is handed over.
//!
//! # `user_ssh_open`
//!
//! Arguments (camelCase, as the page writes them): `{hostId?, entry?, shown?, address?, port?, account?,
//! expectFingerprints?, label?, attempt?, cols, rows}`.
//! - `hostId` + `entry`: the target comes from that access entry of the host (`host_access`; protocol `ssh`): its
//!   address (else the host's newest recorded address), port (else 22) and account; `address`, `port` and `account`
//!   given as well override the entry's (the person edited them in the menu). Without an account anywhere the command
//!   is refused (`user_ssh_open_failed`, kind `no_account`). `shown` is the entry as the dialog showed it: another one now
//!   is refused (kinds `entry_changed`, `needs_confirmation`; `person_entry.rs`).
//! - Without `entry`: `address` and `account` are required, `port` defaults to 22.
//! - `expectFingerprints` (`SHA256:<digest>` each): the keys the host should present. A connect through another core
//!   than the one whose Systems view the person used carries them instead of the host id (design 5). Without them, a
//!   `hostId` of this core's registry gives that host's SSH fingerprints. A different key after login is a warning in
//!   the row (`person.host_differs`), never a refusal.
//! - `label`: the name part of `user-<label>`; default: the registry's machine name of `hostId`, else the address.
//!
//! - `attempt`: names the attempt for `user_open_cancel` (`attempts.rs`). It lasts until the shell's first prompt.
//!
//! The result is `{session, terminal, cols, rows}`: the session's name, the terminal's address for
//! `terminal_subscribe` / `terminal_input` / `terminal_resize`, and its size. The login goes on in that terminal and
//! in the window's usual SSH questions (host key, password); the session's row (`sessions`) follows it. The command
//! runs on the core it is sent to: the window chooses the core (design 5); the session lives on that core and can only
//! be handed to that core's conversations.
//!
//! # Recording the host
//!
//! Without the login probe the session has no machine name, so the registry is not asked to observe it before the
//! hand-over (design 6.2). At login ([`PersonRecorder`]'s `logged_in`), when a host of this core's registry has one of
//! the session's fingerprints (the host the person chose, else exactly one such host), the core's reach is recorded on
//! it and the knowledge layer records the way in (an access entry with the address, port and account). Else, when an
//! agent had added a host for exactly this address without a connection and no host has the key, this login is the
//! record's first connection and gives it its fingerprints (`Registry::observe_added`). Else, when the person
//! typed the address (no `hostId`) and no host has the key, the machine is new and is recorded with its key and address, as
//! after an agent's connect (owner's decision of 2026-12-16, point 6): only once a prompt was seen, because the person's
//! typing alone does not prove a login, and not when another host has this address with another key (a reinstalled
//! machine or a different one: the person decides). A failed or cancelled login records nothing. Deliberate difference from the design's "the address on that host (a narrow registry call)":
//! the registry has no call that adds only an address, and the access entry already records it; a new address on the
//! host itself is recorded at the hand-over's full `observe`. At the hand-over the full record runs as after an
//! agent's connect: the registry observes the host (a new one is announced) and the knowledge layer records the
//! session's connection.

use crate::error::ApiError;
use crate::person_entry::Shown;
use crate::pty_host::Manager;
use crate::services::Services;
use crate::terminals::Term;
use partnerit_kb_tools::{Connection, KnowledgeLayer};
use partnerit_ssh::{PersonHook, PersonOpen, SshManager, Target};
use partnerit_feed::partnerit_systems::{CoreRef, Evidence, Fingerprint, Host, Registry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, Weak};

/// The arguments of `user_ssh_open`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserSshOpen {
    pub host_id: Option<String>,
    /// The id of an `ssh` access entry of `host_id`.
    pub entry: Option<String>,
    /// The entry as the dialog showed it (`person_entry.rs`).
    pub shown: Option<Shown>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub account: Option<String>,
    #[serde(default)]
    pub expect_fingerprints: Vec<String>,
    pub label: Option<String>,
    pub attempt: Option<String>,
    pub cols: u16,
    pub rows: u16,
}

/// The result of `user_ssh_open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserSshOpened {
    pub session: String,
    pub terminal: String,
    pub cols: u16,
    pub rows: u16,
}

fn failed(kind: &str, detail: impl Into<String>) -> ApiError {
    ApiError::with("user_ssh_open_failed", json!({ "kind": kind, "detail": detail.into() }))
}

/// The fields of the access entry the arguments named, already looked up.
#[derive(Debug, Clone, Default)]
struct EntryTarget {
    address: Option<String>,
    port: Option<i64>,
    account: Option<String>,
}

impl From<&partnerit_feed::partnerit_kb::AccessEntry> for EntryTarget {
    fn from(e: &partnerit_feed::partnerit_kb::AccessEntry) -> Self {
        EntryTarget { address: e.address.clone(), port: e.port, account: e.account.clone() }
    }
}

/// The target, the expected fingerprints and the label from the arguments and the registry's record of the host.
fn resolve(a: &UserSshOpen, host: Option<&Host>, entry: Option<&EntryTarget>) -> Result<(Target, Vec<String>, Option<String>), ApiError> {
    // The registry records an address as the agents reached it, `host:port` (`[v6]:port`): its host, and its port as
    // the last default before 22.
    let recorded = host.and_then(Host::newest_address).map(|r| {
        let port = r.address.rsplit_once(':').filter(|(h, _)| !h.contains(':') || h.ends_with(']')).and_then(|(_, p)| p.parse::<i64>().ok());
        (partnerit_kb_tools::sources::host_part(&r.address).unwrap_or_else(|| r.address.clone()), port)
    });
    let address = a
        .address
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| entry.and_then(|e| e.address.clone()))
        .or_else(|| recorded.as_ref().map(|(h, _)| h.clone()))
        .ok_or_else(|| failed("no_address", "No address: name one, or choose an access entry that has one."))?;
    let account = a
        .account
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| entry.and_then(|e| e.account.clone()))
        .ok_or_else(|| failed("no_account", "No account: name the account to log in as."))?;
    let port = a.port.map(i64::from).or_else(|| entry.and_then(|e| e.port)).or_else(|| recorded.and_then(|(_, p)| p)).unwrap_or(22);
    let target = Target::parse(&format!("{}@{}", account.trim(), address.trim()), Some(port)).map_err(|f| failed("bad_target", f.message))?;
    let expect = if a.expect_fingerprints.is_empty() {
        host.map(|h| ssh_fingerprints(&h.fingerprints)).unwrap_or_default()
    } else {
        a.expect_fingerprints.clone()
    };
    let label = a.label.clone().filter(|l| !l.trim().is_empty()).or_else(|| host.and_then(|h| h.shown_name().map(str::to_string)));
    Ok((target, expect, label))
}

/// The values of a host's SSH host-key fingerprints.
fn ssh_fingerprints(f: &[Fingerprint]) -> Vec<String> {
    f.iter().filter(|f| f.kind == partnerit_feed::partnerit_systems::FingerprintKind::SshHostKey).map(|f| f.value.clone()).collect()
}

fn shares_a_key(host: &Host, seen: &[Fingerprint]) -> bool {
    host.fingerprints.iter().any(|f| seen.iter().any(|s| s.kind == f.kind && s.value == f.value))
}

/// The host of this core's registry a person session reached, by its fingerprints alone: the host the person chose
/// when it has one of them, else the only host that has one (several, clones, decide nothing).
fn reached_host(registry: &Registry, chosen: Option<&str>, seen: &[Fingerprint]) -> Option<Host> {
    if seen.is_empty() {
        return None;
    }
    if let Some(h) = chosen.and_then(|id| registry.host(id)) {
        return shares_a_key(&h, seen).then_some(h);
    }
    let mut sharing = registry.hosts().into_iter().filter(|h| shares_a_key(h, seen));
    match (sharing.next(), sharing.next()) {
        (Some(h), None) => Some(h),
        _ => None,
    }
}

/// Whether the login shows a machine the registry does not know (see the module): no host has its key, and no identified
/// host has its address (one that only an agent's merge brought is not known to be the host's).
fn new_machine(registry: &Registry, evidence: &Evidence) -> bool {
    !evidence.fingerprints.is_empty()
        && !registry.hosts().iter().any(|h| shares_a_key(h, &evidence.fingerprints) || (h.is_host() && !h.awaits_identity() && h.known_at(&evidence.address)))
}

/// `user_ssh_open`: see the module.
pub async fn user_ssh_open(services: &Arc<Services>, manager: &Manager, a: UserSshOpen) -> Result<UserSshOpened, ApiError> {
    // The gate first, as for an agent's connect: without a valid login nothing new starts.
    let r = services.require_login()?;
    let host = match (&a.host_id, &r.systems) {
        (Some(id), Some(reg)) => reg.host(&id.trim().to_ascii_lowercase()),
        _ => None,
    };
    if let Some(Err(why)) = host.as_ref().map(crate::registry::host_only) {
        return Err(failed("not_a_host", format!("{why}: no SSH session is opened to it.")));
    }
    let entry = match &a.entry {
        None => None,
        Some(id) => Some(EntryTarget::from(&crate::person_entry::read("user_ssh_open_failed", "ssh", host.as_ref(), r.kb.as_deref(), id, a.shown.as_ref())?)),
    };
    let (target, expect, label) = resolve(&a, host.as_ref(), entry.as_ref())?;
    let started = crate::attempts::begin(services, a.attempt.as_deref(), "ssh", "user_ssh_open_failed")?;
    let opened = r
        .ssh
        .open_person(PersonOpen { target, by: services.user_label(), host_id: host.as_ref().map(|h| h.id.clone()), label, expect, cols: a.cols, rows: a.rows, attempt: started.attempt.clone() })
        .await
        .map_err(|f| crate::attempts::open_failed(&started, "user_ssh_open_failed", f.kind, &f.message))?;
    if started.attempt.is_cancelled() {
        let _ = r.ssh.disconnect_by_user(&opened.session, &services.user_label()).await;
        return Err(crate::attempts::cancelled("user_ssh_open_failed"));
    }
    started.keep(Some(opened.id));
    // The terminal of the window, on the SSH layer's own attach (as `session_view`).
    let core = manager.core_now()?;
    if core.term(&opened.terminal).is_err() {
        if let Some(attached) = r.ssh.terminal_handle(&opened.session) {
            core.insert(opened.terminal.clone(), Arc::new(Term::session_view(attached, opened.id, &r.ssh)));
        }
    }
    crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    Ok(UserSshOpened { session: opened.session, terminal: opened.terminal, cols: opened.cols, rows: opened.rows })
}

/// Records the host of a person session (see the module). Holds weak handles only.
pub struct PersonRecorder {
    pub services: Weak<Services>,
    pub ssh: Weak<SshManager>,
    pub systems: Option<Weak<Registry>>,
    pub knowledge: Option<Weak<KnowledgeLayer>>,
    pub core: CoreRef,
}

impl PersonRecorder {
    /// `prompt_seen` as in [`PersonHook::logged_in`]: only then is a machine that is not known recorded.
    fn record_login(&self, session: &str, prompt_seen: bool) {
        if prompt_seen && self.services.upgrade().is_some_and(|s| !s.attempts().ssh_logged_in(session)) {
            return;
        }
        let (Some(ssh), Some(systems)) = (self.ssh.upgrade(), self.systems.as_ref().and_then(Weak::upgrade)) else { return };
        let Some(info) = ssh.list().into_iter().find(|i| i.name == session) else { return };
        let Some(seen) = ssh.person_fingerprints(session) else { return };
        // Of several clones the chosen one is taken: not one that only an agent's word put in its place.
        let chosen = info.person.as_ref().and_then(|p| p.host_id.as_deref()).map(|id| systems.proven_id(id));
        // The row's target is `account@host:port` (`Target::label`).
        let (destination, port) = info.target.rsplit_once(':').unwrap_or((&info.target, "22"));
        let target = Target::parse(destination, port.parse().ok()).ok();
        let first = || {
            let t = target.as_ref()?;
            let evidence = Evidence::new(&t.host, t.port, None, seen.clone());
            let host = systems.observe_added(&evidence).ok().flatten()?;
            crate::services::announce_recorded(&self.services, host.clone());
            Some(host)
        };
        let new = || {
            let t = target.as_ref().filter(|_| prompt_seen && chosen.is_none())?;
            let evidence = Evidence::new(&t.host, t.port, None, seen.clone());
            let id = new_machine(&systems, &evidence).then(|| crate::services::observe_one(&self.services, &systems, &evidence, &self.core))??;
            systems.host(&id)
        };
        let Some(host) = reached_host(&systems, chosen.as_deref(), &seen).or_else(first).or_else(new) else { return };
        crate::services::record_reach(&systems, &host, &self.core);
        let Some(layer) = self.knowledge.as_ref().and_then(Weak::upgrade) else { return };
        let Some(target) = target else { return };
        let c = Connection { address: Some(target.host.clone()), port: Some(target.port), account: Some(target.user.clone()), ..Default::default() };
        if let Err(e) = layer.record_connection(&host, "ssh", &c) {
            eprintln!("[PartnerIT] the connection to host {} could not be recorded: {e}", host.short_id());
        }
    }

    fn record_hand_over(&self, session: &str) {
        let Some(ssh) = self.ssh.upgrade() else { return };
        // The knowledge layer observes the host itself (and announces a new one) when it resolves the session.
        if let Some(layer) = self.knowledge.as_ref().and_then(Weak::upgrade) {
            layer.record_session_connection("ssh", session);
            return;
        }
        let (Some(systems), Some(evidence)) = (self.systems.as_ref().and_then(Weak::upgrade), ssh.host_evidence(session)) else { return };
        crate::services::observe_one(&self.services, &systems, &evidence, &self.core);
    }
}

impl PersonHook for PersonRecorder {
    fn logged_in(&self, session: &str, prompt_seen: bool) {
        let (me, session) = (self.clone_weak(), session.to_string());
        crate::rt::spawn_blocking(move || me.record_login(&session, prompt_seen));
    }

    fn handed_over(&self, session: &str) {
        let (me, session) = (self.clone_weak(), session.to_string());
        crate::rt::spawn_blocking(move || me.record_hand_over(&session));
    }
}

impl PersonRecorder {
    fn clone_weak(&self) -> PersonRecorder {
        PersonRecorder { services: self.services.clone(), ssh: self.ssh.clone(), systems: self.systems.clone(), knowledge: self.knowledge.clone(), core: self.core.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_feed::partnerit_systems::{FingerprintKind, Observation};

    fn fp(v: &str) -> Fingerprint {
        Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", v).unwrap()
    }

    #[test]
    fn the_target_comes_from_the_arguments_the_entry_and_the_host() {
        let a = UserSshOpen { address: Some("10.0.5.7".into()), account: Some("admin".into()), cols: 80, rows: 24, ..Default::default() };
        let (t, expect, label) = resolve(&a, None, None).unwrap();
        assert_eq!((t.user.as_str(), t.host.as_str(), t.port), ("admin", "10.0.5.7", 22));
        assert!(expect.is_empty() && label.is_none());

        let no_account = UserSshOpen { address: Some("10.0.5.7".into()), ..Default::default() };
        assert_eq!(resolve(&no_account, None, None).unwrap_err().data["kind"], "no_account");
        assert_eq!(resolve(&UserSshOpen::default(), None, None).unwrap_err().data["kind"], "no_address");
        let bad = UserSshOpen { address: Some("-oProxyCommand=x".into()), account: Some("admin".into()), ..Default::default() };
        assert_eq!(resolve(&bad, None, None).unwrap_err().data["kind"], "bad_target");

        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let Observation::New { host } = registry.observe(&Evidence::new("web01.example.test", 2222, Some("web01"), vec![fp("SHA256:fakeFingerprint7")])).unwrap() else {
            panic!("expected a new host")
        };
        let entry = EntryTarget { address: None, port: Some(2200), account: Some("deploy".into()) };
        let a = UserSshOpen { host_id: Some(host.id.clone()), entry: Some("admin".into()), ..Default::default() };
        let (t, expect, label) = resolve(&a, Some(&host), Some(&entry)).unwrap();
        assert_eq!((t.user.as_str(), t.host.as_str(), t.port), ("deploy", "web01.example.test", 2200), "the address falls back to the host's");
        let no_port = EntryTarget { port: None, ..entry.clone() };
        let (t, _, _) = resolve(&a, Some(&host), Some(&no_port)).unwrap();
        assert_eq!(t.port, 2222, "then the port of the recorded address");
        assert_eq!(expect, vec!["SHA256:fakeFingerprint7".to_string()]);
        assert_eq!(label.as_deref(), Some("web01"));
        // The person's own values win; given fingerprints win over the registry's (a connect through another core).
        let a = UserSshOpen { account: Some("root".into()), port: Some(22), expect_fingerprints: vec!["SHA256:fakeOther".into()], ..a };
        let (t, expect, _) = resolve(&a, Some(&host), Some(&entry)).unwrap();
        assert_eq!((t.user.as_str(), t.port), ("root", 22));
        assert_eq!(expect, vec!["SHA256:fakeOther".to_string()]);
    }

    #[test]
    fn a_machine_is_new_without_its_key_and_without_another_machine_at_the_address() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let at = |port: u16, f: Vec<Fingerprint>| Evidence::new("web01.example.test", port, None, f);
        assert!(new_machine(&registry, &at(22, vec![fp("SHA256:fakeKeyA")])));
        assert!(!new_machine(&registry, &at(22, vec![])), "nothing identifies it");
        registry.observe(&at(22, vec![fp("SHA256:fakeKeyA")])).unwrap();
        assert!(!new_machine(&registry, &at(2222, vec![fp("SHA256:fakeKeyA")])), "a known key");
        assert!(!new_machine(&registry, &at(22, vec![fp("SHA256:fakeKeyB")])), "another key at a known address is the person's to decide");
        assert!(new_machine(&registry, &at(2222, vec![fp("SHA256:fakeKeyB")])));
        // An address that only an agent's merge brought to a host is not known to be its: the machine there is a new one.
        let known = registry.hosts().remove(0);
        let partnerit_feed::partnerit_systems::HostAddition::Created(agents) = registry.add_host_by_agent("other.example.test", 22, None, "claude:conv-example", "seen in a list", false).unwrap() else { panic!("a new record") };
        registry.merge_claimed_hosts(&known.id, &agents.id).unwrap();
        assert!(new_machine(&registry, &Evidence::new("other.example.test", 22, None, vec![fp("SHA256:fakeKeyC")])));
    }

    #[test]
    fn the_reached_host_is_told_by_its_fingerprints_alone() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let new = |addr: &str, name: &str, f: &str| match registry.observe(&Evidence::new(addr, 22, Some(name), vec![fp(f)])).unwrap() {
            Observation::New { host } => host,
            other => panic!("expected a new host, got {other:?}"),
        };
        let a = new("a.example.test", "a", "SHA256:fakeKeyA");
        let c1 = new("c1.example.test", "c1", "SHA256:fakeKeyClone");
        // A clone: the person said it is another machine with the same key.
        let c2 = registry.create_host(&Evidence::new("c2.example.test", 22, Some("c2"), vec![fp("SHA256:fakeKeyClone")])).unwrap();
        assert_eq!(reached_host(&registry, None, &[fp("SHA256:fakeKeyA")]).map(|h| h.id), Some(a.id.clone()));
        assert_eq!(reached_host(&registry, None, &[fp("SHA256:fakeKeyClone")]), None, "clones decide nothing");
        assert_eq!(reached_host(&registry, Some(&c2.id), &[fp("SHA256:fakeKeyClone")]).map(|h| h.id), Some(c2.id.clone()));
        assert_eq!(reached_host(&registry, Some(&c1.id), &[fp("SHA256:fakeKeyA")]), None, "the chosen host does not have the key");
        assert_eq!(reached_host(&registry, None, &[]), None);
        assert_eq!(reached_host(&registry, None, &[fp("SHA256:fakeUnknown")]), None);
    }
}
