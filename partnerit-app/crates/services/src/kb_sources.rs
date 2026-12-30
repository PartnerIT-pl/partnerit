//! The RDP, VNC and web sessions as sources of the knowledge layer (`partnerit_kb_tools::SessionSource`), so the `kb_*`
//! tools find the host of such a session as they do for SSH, and `kb_collect` runs the Windows collectors through an
//! RDP session's PowerShell worker.
//!
//! Each far end is the one the plan names (job-4lj.73): an RDP session's server certificate with the computer name it
//! names (with the certificate of an Entra device, which is a new one each day: the host the person chose, else the
//! device's id with the computer's name); a VNC session's tunnel end (the SSH host key when the VNC server runs on the tunnel's host, else the
//! server's address), or the server's address for a direct session; a web session's page origin. A person's session
//! for a host the person chose names that host as well (`chosen_host`, job-9joi). The matching rules are `partnerit_kb_tools::sources`'.

use std::sync::{Arc, Weak};
use std::time::Duration;

use partnerit_identity::ConversationId;
use partnerit_console::{ConsoleManager, Destination, Interface};
use partnerit_kb_tools::sources::{rdp_device_far_end, rdp_far_end, telnet_far_end, vnc_direct_far_end, vnc_far_end, web_far_end_via, BoxFuture};
use partnerit_kb_tools::{Connection, FarEnd, KnowledgeLayer, PsOutput, SessionSource, SourceFail};
use partnerit_rdp_tools::RdpManager;
use partnerit_vnc_tools::VncManager;
use partnerit_web_tools::WebManager;

/// Attaches the sources to the knowledge layer.
///
/// The sources hold the managers weakly: the layer's tools live in the MCP host, which the managers reach, so a strong
/// reference would make a cycle that keeps the services (and their audit log's lock) alive after the core stops.
pub fn attach(layer: &KnowledgeLayer, rdp: &Arc<RdpManager>, vnc: &Arc<VncManager>, web: &Arc<WebManager>, console: &Arc<ConsoleManager>) {
    layer.add_session_source(Arc::new(RdpSource(Arc::downgrade(rdp))));
    layer.add_session_source(Arc::new(VncSource(Arc::downgrade(vnc))));
    layer.add_session_source(Arc::new(WebSource(Arc::downgrade(web))));
    for way in [Interface::Telnet, Interface::Serial] {
        layer.add_session_source(Arc::new(ConsoleSource(Arc::downgrade(console), way)));
    }
}

const ENDED: &str = "ENDED";

/// The far end of a session that the workspace gate has not let pass: nobody records or reads its host before the person's
/// answer (`partnerit_tool_common::workspace::Passage`).
fn not_judged() -> FarEnd {
    FarEnd::Unknown { reason: "its connection is not finished".into() }
}

/// The far end of an RDP session, also before the workspace gate let it pass: for the gate itself.
pub(crate) fn rdp_end(m: &RdpManager, session: &str) -> Option<FarEnd> {
    let s = m.session(session)?;
    // Otherwise the person's connection to a host they chose would make a second record of it, or ask "the same machine?" where
    // the person has said it.
    if let Some(record) = s.host_by_choice() {
        return Some(FarEnd::Record { record: record.to_string(), what: "the host the person opened it from".into() });
    }
    let info = s.rdp().info();
    if let Some(d) = &info.entra_device {
        return Some(rdp_device_far_end(&s.target.host, s.target.port, info.server_name.as_deref(), &d.fingerprint().hex()));
    }
    Some(rdp_far_end(&s.target.host, s.target.port, info.server_name.as_deref(), &info.fingerprint.hex()))
}

pub struct RdpSource(pub Weak<RdpManager>);

impl SessionSource for RdpSource {
    fn protocol(&self) -> &'static str {
        "rdp"
    }

    fn sessions(&self) -> Vec<String> {
        let Some(m) = self.0.upgrade() else { return Vec::new() };
        m.list().into_iter().filter(|s| s.state != ENDED).map(|s| s.name).collect()
    }

    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        let Some(m) = self.0.upgrade() else { return Vec::new() };
        m.list().into_iter().filter(|s| s.state != ENDED && s.holder.as_ref() == Some(who)).map(|s| s.name).collect()
    }

    fn holder(&self, session: &str) -> Option<ConversationId> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED).and_then(|s| s.holder)
    }

    fn opener(&self, session: &str) -> Option<ConversationId> {
        self.0.upgrade()?.standing(session)?.opener
    }

    fn person_custody(&self, session: &str) -> Option<Option<ConversationId>> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED).and_then(|s| s.person).map(|p| p.delegate)
    }

    fn far_end(&self, session: &str) -> Option<FarEnd> {
        let m = self.0.upgrade()?;
        if !m.standing(session)?.passed {
            return Some(not_judged());
        }
        rdp_end(&m, session)
    }

    fn connection(&self, session: &str) -> Option<Connection> {
        let m = self.0.upgrade()?;
        let s = m.session(session)?;
        let info = m.list().into_iter().find(|i| i.name == session && i.state != ENDED)?;
        Some(Connection { address: Some(s.target.host.clone()), port: Some(s.target.port), account: Some(info.account), domain: info.domain, ..Connection::default() })
    }

    fn session_key(&self, session: &str) -> Option<String> {
        let Some(m) = self.0.upgrade() else { return None };
        m.list().into_iter().find(|s| s.name == session).map(|s| s.key)
    }

    fn runs_powershell(&self) -> bool {
        true
    }

    fn run_powershell<'a>(&'a self, who: &'a ConversationId, session: &'a str, command: &'a str, timeout: Duration, tool: &'static str, label: &'a str) -> BoxFuture<'a, Result<PsOutput, SourceFail>> {
        Box::pin(async move {
            let Some(m) = self.0.upgrade() else {
                return Err(SourceFail { kind: "session_not_found".to_string(), message: format!("The RDP session '{session}' is gone: the core is stopping.") });
            };
            match m.exec_labelled(who, session, command, timeout, tool, label).await {
                Ok(r) => Ok(PsOutput { output: r.output.unwrap_or_default(), exit_code: Some(r.exit_code) }),
                Err(f) => Err(SourceFail { kind: f.kind.to_string(), message: f.message }),
            }
        })
    }
}

pub struct VncSource(pub Weak<VncManager>);

impl SessionSource for VncSource {
    fn protocol(&self) -> &'static str {
        "vnc"
    }

    fn sessions(&self) -> Vec<String> {
        let Some(m) = self.0.upgrade() else { return Vec::new() };
        m.list().into_iter().filter(|s| s.state != ENDED).map(|s| s.name).collect()
    }

    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        let Some(m) = self.0.upgrade() else { return Vec::new() };
        m.list().into_iter().filter(|s| s.state != ENDED && s.holder.as_ref() == Some(who)).map(|s| s.name).collect()
    }

    fn holder(&self, session: &str) -> Option<ConversationId> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED).and_then(|s| s.holder)
    }

    fn opener(&self, session: &str) -> Option<ConversationId> {
        self.0.upgrade()?.standing(session)?.opener
    }

    fn person_custody(&self, session: &str) -> Option<Option<ConversationId>> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED).and_then(|s| s.person).map(|p| p.delegate)
    }

    fn far_end(&self, session: &str) -> Option<FarEnd> {
        let Some(m) = self.0.upgrade() else { return None };
        let s = m.session(session)?;
        if !m.standing(session)?.passed {
            return Some(not_judged());
        }
        Some(match s.tunnel_view() {
            Some(v) => vnc_far_end(Some((v.ssh_target.as_str(), v.remote.as_str(), v.host_fingerprints.as_slice()))),
            None => vnc_direct_far_end(&s.target.host),
        })
    }

    fn chosen_host(&self, session: &str) -> Option<String> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED)?.person?.host_id
    }

    fn connection(&self, session: &str) -> Option<Connection> {
        let m = self.0.upgrade()?;
        let s = m.session(session)?;
        if m.list().into_iter().find(|i| i.name == session).is_none_or(|i| i.state == ENDED) {
            return None;
        }
        // Through a tunnel the address is the server's as the SSH end sees it, and `via` names that end; a direct
        // session has the address of the target itself.
        Some(match s.tunnel_view() {
            Some(v) => {
                let (host, port) = v.remote.rsplit_once(':').map(|(h, p)| (h.to_string(), p.parse().ok()))?;
                Connection { address: Some(host), port, via: Some(v.ssh_target), ..Connection::default() }
            }
            None => Connection { address: Some(s.target.host.clone()), port: Some(s.target.port), ..Connection::default() },
        })
    }

    fn session_key(&self, session: &str) -> Option<String> {
        let Some(m) = self.0.upgrade() else { return None };
        m.list().into_iter().find(|s| s.name == session).map(|s| s.key)
    }
}

/// The consoles of one way in: the knowledge base keeps Telnet and serial entries apart, one manager holds both.
pub struct ConsoleSource(pub Weak<ConsoleManager>, pub Interface);

impl ConsoleSource {
    fn open(&self) -> Vec<partnerit_console::SessionInfo> {
        let Some(m) = self.0.upgrade() else { return Vec::new() };
        m.list().into_iter().filter(|s| s.state != ENDED && s.interface == self.1.as_str()).collect()
    }

    fn one(&self, session: &str) -> Option<partnerit_console::SessionInfo> {
        self.open().into_iter().find(|s| s.name == session)
    }
}

impl SessionSource for ConsoleSource {
    fn protocol(&self) -> &'static str {
        self.1.as_str()
    }

    fn sessions(&self) -> Vec<String> {
        self.open().into_iter().map(|s| s.name).collect()
    }

    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        self.open().into_iter().filter(|s| s.holder.as_ref() == Some(who)).map(|s| s.name).collect()
    }

    fn holder(&self, session: &str) -> Option<ConversationId> {
        self.one(session)?.holder
    }

    fn opener(&self, session: &str) -> Option<ConversationId> {
        self.0.upgrade()?.standing(session)?.opener
    }

    fn person_custody(&self, session: &str) -> Option<Option<ConversationId>> {
        self.one(session)?.person.map(|p| p.delegate)
    }

    fn far_end(&self, session: &str) -> Option<FarEnd> {
        self.one(session)?;
        let m = self.0.upgrade()?;
        if !m.standing(session)?.passed {
            return Some(not_judged());
        }
        Some(match &m.session(session)?.to {
            Destination::Telnet { host, port } => telnet_far_end(host, *port),
            Destination::Serial { port, .. } => FarEnd::Unknown { reason: format!("nothing says which device is behind the serial port {port}: only the user knows") },
        })
    }

    fn chosen_host(&self, session: &str) -> Option<String> {
        self.one(session)?.person?.host_id
    }

    fn connection(&self, session: &str) -> Option<Connection> {
        let i = self.one(session)?;
        let s = self.0.upgrade()?.session(session)?;
        Some(match &s.to {
            Destination::Telnet { host, port } => Connection { address: Some(host.clone()), port: Some(*port), account: i.account, ..Connection::default() },
            Destination::Serial { port, line } => Connection { serial_port: Some(port.clone()), line: Some(line.to_string()), ready_lines: Some(line.ready_lines), account: i.account, ..Connection::default() },
        })
    }

    fn session_key(&self, session: &str) -> Option<String> {
        self.0.upgrade()?.list().into_iter().find(|s| s.name == session).map(|s| s.key)
    }
}

/// The address of the panel for the record of the way in. The host it is recorded on is the one the person chose or the
/// one of the tunnel (`named`), else the one of the page the session is on now: then a page of another host says nothing
/// about the panel, and nothing is recorded.
fn panel_origin(opened: &str, now: &str, named: bool) -> Option<String> {
    use crate::sessions::target_host_part as host;
    (named || (!now.is_empty() && host(opened) == host(now))).then(|| opened.to_string())
}

/// The page the session is on, when it belongs to the panel: of the panel's host, and through a tunnel of the very origin,
/// because every other site's connections go directly.
fn panel_page(opened: &str, origin: &str, url: &str, tunnelled: bool) -> Vec<String> {
    use crate::sessions::target_host_part as host;
    let same = !origin.is_empty() && if tunnelled { opened == origin } else { host(opened) == host(origin) };
    if same { vec![url.to_string()] } else { Vec::new() }
}

pub struct WebSource(pub Weak<WebManager>);

impl SessionSource for WebSource {
    fn protocol(&self) -> &'static str {
        "web"
    }

    fn sessions(&self) -> Vec<String> {
        let Some(m) = self.0.upgrade() else { return Vec::new() };
        m.list().into_iter().filter(|s| s.state != ENDED).map(|s| s.name).collect()
    }

    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        let Some(m) = self.0.upgrade() else { return Vec::new() };
        m.list().into_iter().filter(|s| s.state != ENDED && s.holder.as_ref() == Some(who)).map(|s| s.name).collect()
    }

    fn holder(&self, session: &str) -> Option<ConversationId> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED).and_then(|s| s.holder)
    }

    fn opener(&self, session: &str) -> Option<ConversationId> {
        self.0.upgrade()?.standing(session)?.opener
    }

    fn person_custody(&self, session: &str) -> Option<Option<ConversationId>> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED).and_then(|s| s.person).map(|p| p.delegate)
    }

    fn far_end(&self, session: &str) -> Option<FarEnd> {
        let Some(m) = self.0.upgrade() else { return None };
        let s = m.list().into_iter().find(|s| s.name == session && s.state != ENDED)?;
        if !m.standing(session)?.passed {
            return Some(not_judged());
        }
        // Through a tunnel (`via`, job-vygv) a panel on the SSH host's own loopback is that host, known by its key.
        let tunnel = m.session(session).and_then(|x| x.tunnel_view());
        // Through the core's port-forward (`kubernetes`, job-kps7) the panel is part of the cluster its context reaches.
        if let Some(t) = tunnel.as_ref().filter(|t| t.kind == "kubernetes") {
            return Some(match &t.record {
                Some(record) => FarEnd::Record { record: record.clone(), what: format!("the cluster of the context {:?} (the page {} is forwarded to {})", t.through, s.origin, t.remote) },
                None => FarEnd::Unknown { reason: "the cluster of its port-forward is not known".into() },
            });
        }
        // Through the core's Session Manager forward (`aws_ssm`, job-m9st) the panel's instance is a resource of the
        // account its profile reaches: the account's record is the session's host.
        if let Some(t) = tunnel.as_ref().filter(|t| t.kind == "aws_ssm") {
            return Some(match &t.record {
                Some(record) => FarEnd::Record { record: record.clone(), what: format!("the AWS account of the profile {:?} (the page {} is forwarded to {} through Session Manager)", t.through, s.origin, t.remote) },
                None => FarEnd::Unknown { reason: "the account of its Session Manager forward is not known".into() },
            });
        }
        // Through the core's IAP forward (`gcp_iap`, job-3ie8) the instance is a resource of the linked project: the
        // project's account record is the session's host.
        if let Some(t) = tunnel.as_ref().filter(|t| t.kind == "gcp_iap") {
            return Some(match &t.record {
                Some(record) => FarEnd::Record { record: record.clone(), what: format!("the Google Cloud project {:?} (the page {} is forwarded to {} through IAP)", t.through, s.origin, t.remote) },
                None => FarEnd::Unknown { reason: "the project of its IAP forward is not known".into() },
            });
        }
        // Through the core's Azure Bastion tunnel (`azure_bastion`, job-jh8v) the VM is a resource of the linked
        // subscription: the subscription's account record is the session's host.
        if let Some(t) = tunnel.as_ref().filter(|t| t.kind == "azure_bastion") {
            return Some(match &t.record {
                Some(record) => FarEnd::Record { record: record.clone(), what: format!("the Azure subscription {:?} (the page {} is forwarded to {} through Azure Bastion)", t.through, s.origin, t.remote) },
                None => FarEnd::Unknown { reason: "the subscription of its Azure Bastion tunnel is not known".into() },
            });
        }
        Some(web_far_end_via(&s.origin, tunnel.as_ref().map(|t| (t.through.as_str(), t.remote.as_str(), t.host_fingerprints.as_slice()))))
    }

    fn chosen_host(&self, session: &str) -> Option<String> {
        let m = self.0.upgrade()?;
        m.list().into_iter().find(|s| s.name == session && s.state != ENDED)?.person?.host_id
    }

    fn connection(&self, session: &str) -> Option<Connection> {
        let m = self.0.upgrade()?;
        let s = m.list().into_iter().find(|s| s.name == session && s.state != ENDED)?;
        // The origin the session was opened with, not the one of the page it is on now: a page can lead to another site. A
        // panel reached through an SSH tunnel records that way in as `via` (`account@host:port` of the SSH end, job-vygv).
        // Through the core's port-forward (job-kps7) the way in is what it forwards to, on the cluster's record. A browser on the
        // person's computer (`placement: local`) makes no difference: this core opens every connection of it (`partnerit_web::proxy`,
        // the relay of the link), so the panel is one this core reached.
        let named = s.person.as_ref().is_some_and(|p| p.host_id.is_some()) || s.tunnel.as_ref().is_some_and(|t| t.kind != "ssh");
        let opened = m.standing(session)?.address;
        let origin = panel_origin(&opened, &s.origin, named)?;
        let pages = panel_page(&opened, &s.origin, &s.url, s.tunnel.is_some());
        let way = match s.tunnel {
            Some(t) if t.kind == "kubernetes" => Connection { url: Some(origin), kubernetes: Some(t.remote), ..Connection::default() },
            // job-m9st: what the Session Manager forward reaches, on the account's record.
            Some(t) if t.kind == "aws_ssm" => Connection { url: Some(origin), aws_ssm: Some(t.remote), ..Connection::default() },
            // job-3ie8: what the IAP forward reaches, on the project's record.
            Some(t) if t.kind == "gcp_iap" => Connection { url: Some(origin), gcp_iap: Some(t.remote), ..Connection::default() },
            // job-jh8v: what the Azure Bastion tunnel reaches, on the subscription's record.
            Some(t) if t.kind == "azure_bastion" => Connection { url: Some(origin), azure_bastion: Some(t.remote), ..Connection::default() },
            t => Connection { url: Some(origin), via: t.map(|t| t.via), ..Connection::default() },
        };
        Some(Connection { pages, ..way })
    }

    fn session_key(&self, session: &str) -> Option<String> {
        let Some(m) = self.0.upgrade() else { return None };
        m.list().into_iter().find(|s| s.name == session).map(|s| s.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page that leads the browser elsewhere does not change what is recorded as the panel's address.
    #[test]
    fn the_panel_is_the_address_the_session_was_opened_with() {
        let opened = "https://panel.example.test:8443";
        assert_eq!(panel_origin(opened, "https://elsewhere.example.test", true).as_deref(), Some(opened));
        assert_eq!(panel_origin(opened, "https://elsewhere.example.test", false), None);
        assert_eq!(panel_origin(opened, "https://panel.example.test", false).as_deref(), Some(opened));
        assert_eq!(panel_origin(opened, "", false), None);
    }

    #[test]
    fn a_page_counts_for_the_panel_only_on_its_host_and_in_its_tunnel() {
        let opened = "http://panel.example.test";
        let page = |origin: &str, tunnelled| panel_page(opened, origin, &format!("{origin}/login"), tunnelled);
        assert_eq!(page("https://panel.example.test", false), ["https://panel.example.test/login"], "a redirect to https");
        assert_eq!(page(opened, true), ["http://panel.example.test/login"]);
        assert!(page("https://panel.example.test", true).is_empty(), "not through the tunnel");
        assert!(page("https://evil.example.test", false).is_empty() && panel_page(opened, "", "about:blank", false).is_empty());
    }
}
