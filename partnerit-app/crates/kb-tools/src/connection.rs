//! Connection facts: after a successful login the knowledge layer records how the session came in as an access entry
//! of the host (`access.<protocol>[<id>].…`, collector `connection.<protocol>`, see `partnerit_kb::access`), so a host
//! first seen over SSH on port 2222 has `access.ssh[2222]` from then on. Names, ports and addresses only: the account
//! name is recorded, never a secret (owner's decision 12 of the direct-connection design).
//!
//! The caller is the application's connect observer ([`KnowledgeLayer::record_open_connections`], called after every
//! successful connect tool of an agent) and, for a session the person opens, the code that opens it
//! ([`KnowledgeLayer::record_session_connection`]). Recording again what is already known writes nothing.
//!
//! A web panel, a direct VNC server and a Telnet console are known by their address alone, which makes no host. So an agent that
//! opens the panel of a switch and then writes the switch down (`kb_add_host`, `kb_fact`) has connected before there was
//! anything to record it on: those two tools record the caller's open sessions again
//! ([`KnowledgeLayer::record_sessions_of`]). A session that ended before stays unrecorded: nothing kept says afterwards that it
//! was let in and not led elsewhere. `kb_merge_hosts` records none: which records are one machine is the agent's word, and it
//! must not make an address it opened one of a host the person knows.

use partnerit_kb::{ConnectionInput, ConnectionOutcome};
use partnerit_identity::ConversationId;
use partnerit_systems::{Host, View};

use crate::layer::{HostOf, KnowledgeLayer, SessionRef};
use crate::sources::Connection;

/// `account@host:port` of an SSH session's target label (`SessionInfo::target`).
fn ssh_connection(target: &str) -> Option<Connection> {
    let (account, hostport) = target.split_once('@')?;
    let (host, port) = hostport.rsplit_once(':')?;
    Some(Connection { address: Some(host.to_string()), port: port.parse().ok(), account: Some(account.to_string()), ..Connection::default() })
}

impl KnowledgeLayer {
    /// The text that names this core in `reached_from` (`<account>@<computer> (<instance>)`), and its computer.
    pub fn core_label(&self) -> (String, String) {
        match self.core.get() {
            Some(c) => (format!("{}@{} ({})", c.account, c.host, c.instance), c.host.clone()),
            None => (String::new(), String::new()),
        }
    }

    /// The instance id of this core (`core-` and 32 hex digits), once the core is named. The bindings of other cores name theirs.
    pub fn core_instance(&self) -> Option<String> {
        self.core.get().map(|c| c.instance.clone())
    }

    /// Records how a session came in on `host`, for the protocol `protocol` (`ssh`, `rdp`, `vnc`, `web`).
    /// The person opened it; the route of an agent's session is recorded as one to confirm
    /// ([`partnerit_kb::Kb::record_agent_connection`]).
    pub fn record_connection(&self, host: &Host, protocol: &str, c: &Connection) -> Result<ConnectionOutcome, partnerit_kb::Error> {
        self.record_way(host, protocol, c, false)
    }

    fn record_way(&self, host: &Host, protocol: &str, c: &Connection, by_agent: bool) -> Result<ConnectionOutcome, partnerit_kb::Error> {
        let (core, core_host) = self.core_label();
        let target = match (&c.url, &c.address, c.port, c.display) {
            _ if c.serial_port.is_some() => format!("serial port {}", c.serial_port.as_deref().unwrap_or_default()),
            (Some(u), ..) => u.clone(),
            (None, Some(a), Some(p), _) => format!("{a}:{p}"),
            (None, Some(a), None, Some(d)) => format!("{a} display {d}"),
            (None, Some(a), ..) => a.clone(),
            _ => "the host".to_string(),
        };
        let from = if core_host.is_empty() { String::new() } else { format!(" from {core_host}") };
        let input = ConnectionInput {
            protocol: protocol.to_string(),
            id: None,
            address: c.address.clone(),
            port: c.port.map(i64::from),
            display: c.display.map(i64::from),
            url: c.url.clone(),
            account: c.account.clone(),
            domain: c.domain.clone(),
            via: c.via.clone(),
            kubernetes: c.kubernetes.clone(),
            aws_ssm: c.aws_ssm.clone(),
            gcp_iap: c.gcp_iap.clone(),
            azure_bastion: c.azure_bastion.clone(),
            serial_port: c.serial_port.clone(),
            line: c.line.clone(),
            ready_lines: c.ready_lines,
            pages: c.pages.clone(),
            systems: host.systems.clone(),
            core,
            command: format!("connected to {target}{from}"),
        };
        if by_agent {
            self.kb.record_agent_connection(&host.id, &input, None)
        } else {
            // The person went to this address for this host, so an address that only an agent's merge brought counts now.
            for at in input.url.iter().chain(&input.address) {
                if let Err(e) = self.systems.person().vouch_address(&host.id, at) {
                    eprintln!("[PartnerIT] the address of host {} could not be marked as the person's: {e}", host.short_id());
                }
            }
            self.kb.record_connection(&host.id, &input, None)
        }
    }

    /// How the named session of an attached source came in, when it is connected.
    pub fn connection_of(&self, protocol: &str, session: &str) -> Option<Connection> {
        self.sources().into_iter().find(|s| s.protocol() == protocol)?.connection(session)
    }

    /// Records the connection of the named session of `protocol`, when its host is the registry's and it is logged
    /// in. A session the person opened for a host they chose is recorded on that host ([`crate::SessionSource::chosen_host`],
    /// job-9joi). A failure is logged and never reaches the caller: the login succeeded.
    pub fn record_session_connection(&self, protocol: &str, session: &str) {
        self.record_session(protocol, session, None);
    }

    /// [`Self::record_session_connection`]; with `for_host` only when the session is one to that host, in that view.
    fn record_session(&self, protocol: &str, session: &str, for_host: Option<(&str, &View)>) {
        // A host that is seen here for the first time starts where the one who opened the session works.
        let holder;
        let by_agent;
        let mut chosen = None;
        let (s, c) = match protocol {
            "ssh" => {
                let Some(ssh) = self.ssh() else { return };
                let Some(info) = ssh.list().into_iter().find(|i| i.name == session) else { return };
                let Some(c) = ssh_connection(&info.target) else { return };
                by_agent = info.person.is_none();
                holder = if by_agent { info.holder } else { None };
                (SessionRef { protocol: "ssh", name: session.to_string(), source: None }, c)
            }
            other => {
                let Some(src) = self.sources().into_iter().find(|s| s.protocol() == other) else { return };
                let Some(mut c) = src.connection(session) else { return };
                c.pages = self.pages_seen(src.session_key(session), c.pages);
                by_agent = src.person_custody(session).is_none();
                holder = if by_agent { src.holder(session) } else { None };
                chosen = src.chosen_host(session);
                (SessionRef { protocol: src.protocol(), name: session.to_string(), source: Some(src) }, c)
            }
        };
        // The person opened it from a record that only an agent said is another host. That host is not what they chose, so the
        // session says nothing about it, also not by the address: the way in waits there for the person.
        if chosen.as_deref().is_some_and(|id| self.systems.person().merge_was_claimed(id)) {
            return;
        }
        // A session whose host the registry cannot tell (still connecting, ambiguous, a changed key) records nothing.
        let view = match for_host {
            Some((_, view)) => view.clone(),
            None => holder.map_or_else(|| self.whole(), |who| self.view_of(&self.scope_of(&who))),
        };
        let found = match chosen.and_then(|id| view.host(&id)).filter(Host::is_host) {
            // The person's choice in the window; the core is recorded as reaching it, as for a host found by its far end.
            Some(h) => self.reached_host(h, &view),
            None => self.host_of(&s, &view),
        };
        let HostOf::Known(host) = found else { return };
        if for_host.is_some_and(|(id, _)| id != host.id) {
            return;
        }
        if let Err(e) = self.record_way(&host, s.protocol, &c, by_agent) {
            eprintln!("[PartnerIT] the connection to host {} could not be recorded: {e}", host.short_id());
        }
    }

    /// The pages a session was seen on so far, with those it is on now: the agent has gone on from the login page when it writes
    /// the panel's address down.
    fn pages_seen(&self, key: Option<String>, now: Vec<String>) -> Vec<String> {
        const MOST: usize = 50;
        let Some(key) = key else { return now };
        let mut all = self.pages.lock().unwrap_or_else(|p| p.into_inner());
        let seen = all.entry(key).or_default();
        for page in now {
            if seen.len() < MOST {
                seen.insert(page);
            }
        }
        seen.iter().cloned().collect()
    }

    /// Records the open sessions of the conversation `who` that reach `host`, as after a connect, when the host or a way into it
    /// was written down while they were open. `view` is that conversation's. Only sessions it opened, holds, or was handed by
    /// the person: another conversation's may belong to another workspace, and the person's is not to be learned of from here.
    pub(crate) fn record_sessions_of(&self, who: &ConversationId, host: &str, view: &View) {
        if let Some(ssh) = self.ssh() {
            for i in ssh.list() {
                let own = match &i.person {
                    Some(p) => p.delegate.as_ref() == Some(who),
                    None => i.holder.as_ref() == Some(who) || ssh.standing(&i.name).and_then(|s| s.opener).as_ref() == Some(who),
                };
                if own && self.may_use_session(who, view, "ssh", &i.name) {
                    self.record_session("ssh", &i.name, Some((host, view)));
                }
            }
        }
        for src in self.sources() {
            for name in src.sessions() {
                let own = match src.person_custody(&name) {
                    Some(delegate) => delegate.as_ref() == Some(who),
                    None => src.holder(&name).as_ref() == Some(who) || src.opener(&name).as_ref() == Some(who),
                };
                if own && self.may_use_session(who, view, src.protocol(), &name) {
                    self.record_session(src.protocol(), &name, Some((host, view)));
                }
            }
        }
    }

    /// [`Self::record_sessions_of`] after an agent wrote the fact `key`: only for a way in that says enough to be used (a URL, or
    /// an address with its port or display), so that a session is not taken for an entry that is still being written.
    pub(crate) fn record_written_way(&self, who: &ConversationId, host: &Host, key: &str, view: &View) {
        let Ok(Some(k)) = partnerit_kb::parse_access_key(key) else { return };
        let written = self.kb.access_entries(&host.id, &host.systems, false).into_iter().find(|e| e.protocol == k.protocol && e.id == k.id);
        if written.is_some_and(|e| e.needs_confirmation && (e.url.is_some() || (e.address.is_some() && (e.port.is_some() || e.display.is_some())))) {
            self.record_sessions_of(who, &host.id, view);
        }
    }

    /// Records the connection of every open session of the layer's protocols (SSH and every attached source): the
    /// call after a successful connect tool. Sessions already recorded write nothing.
    pub fn record_open_connections(&self) {
        if let Some(ssh) = self.ssh() {
            for info in ssh.list() {
                self.record_session_connection("ssh", &info.name);
            }
        }
        let open: std::collections::HashSet<String> = self.sources().iter().flat_map(|s| s.sessions().into_iter().filter_map(|n| s.session_key(&n)).collect::<Vec<_>>()).collect();
        self.pages.lock().unwrap_or_else(|p| p.into_inner()).retain(|key, _| open.contains(key));
        for src in self.sources() {
            let protocol: &'static str = src.protocol();
            for name in src.sessions() {
                self.record_session_connection(protocol, &name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ssh_target_label_gives_account_address_and_port() {
        let c = ssh_connection("admin@web.example.test:2222").unwrap();
        assert_eq!((c.account.as_deref(), c.address.as_deref(), c.port), (Some("admin"), Some("web.example.test"), Some(2222)));
        assert!(ssh_connection("no-at-sign:22").is_none() && ssh_connection("a@host").is_none());
    }
}
