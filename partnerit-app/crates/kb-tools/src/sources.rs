//! Sessions of the protocols other than SSH (RDP, VNC, web) for the knowledge tools, and how their far end is matched
//! to a host of the registry.
//!
//! The SSH layer is the knowledge layer's own; the other layers are attached by the caller as [`SessionSource`]s
//! ([`crate::KnowledgeLayer::add_session_source`]), so this crate does not depend on the RDP, VNC or web clients.
//!
//! A session's far end ([`FarEnd`]) is matched with the same rules as an SSH session's host, and what is ambiguous is
//! left to the person:
//! - [`FarEnd::Evidence`]: fingerprints with the machine name and the address, matched by the registry exactly as an
//!   SSH host (`partnerit_systems::Registry::observe`): an RDP session's certificate with the computer name it names,
//!   or the SSH host key of the host a VNC tunnel ends on when the VNC server runs on that host. A new host is recorded
//!   (and the window asks which system it belongs to); a changed key or name, or clones that cannot be told apart, are
//!   refused until the person decides in the application.
//! - [`FarEnd::Address`]: only a network name or address is known (a web page's origin, a VNC server behind a tunnel to
//!   another machine, a VNC server reached directly). It is matched against the addresses the registry has seen the hosts at, whatever the port: one
//!   host is that host; several are ambiguous and the agent asks the person and names the `host`; none is not
//!   identified. An address alone never creates a host: the registry's identity is a fingerprint.
//! - [`FarEnd::Unknown`]: no host of the registry can be meant (a server on the core's own computer, a session still
//!   connecting).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use partnerit_identity::ConversationId;
use partnerit_systems::{Evidence, Fingerprint, FingerprintKind};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What identifies the far end of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FarEnd {
    /// Matched by the registry like an SSH host. `what` says where the evidence comes from, for a message.
    Evidence { evidence: Evidence, what: String },
    /// Only a network name or address (`host` without a port). `what` says where it comes from, for a message.
    Address { host: String, what: String },
    /// No host of the registry can be meant; `reason` says why, for the agent.
    Unknown { reason: String },
    /// A record the core itself reached, by its identifier: the cluster a web session's `kubectl port-forward` runs
    /// against (job-kps7), or the cloud account a Session Manager port forward runs in (job-m9st), or the Google Cloud project of an IAP
    /// forward (job-3ie8), or the Azure subscription of a Bastion tunnel (job-jh8v). Or the host a person
    /// opened a desktop from, when its certificate cannot tell. `what` says how, for a message.
    Record { record: String, what: String },
}

/// How a logged-in session came in, as its source knows it: what a connection fact records (names, ports and
/// addresses only; `partnerit_kb::Kb::record_connection` checks every field).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Connection {
    /// The host name or address connected to (the far end of the tunnel, for VNC).
    pub address: Option<String>,
    pub port: Option<u16>,
    pub display: Option<u16>,
    /// The page the session opened (web), `scheme://host:port/path`.
    pub url: Option<String>,
    /// The pages of the panel the session is on (web), as `scheme://host[:port]/path`: a login page, or `https` after a redirect
    /// (`partnerit_kb::ConnectionInput::pages`). Never a page of another host than the panel's.
    pub pages: Vec<String>,
    /// The account name used (never a password).
    pub account: Option<String>,
    /// The Windows domain of the account (RDP).
    pub domain: Option<String>,
    /// `account@host:port` of the SSH end of the tunnel a VNC or web session runs through.
    pub via: Option<String>,
    /// What the core forwards a web panel inside a cluster to (`<namespace>/service/<name>:<port>`, job-kps7); the session
    /// is recorded on the cluster's record.
    pub kubernetes: Option<String>,
    /// What the core forwards a web panel on a private AWS host to through Session Manager (`<instance id>:<port>` or
    /// `<instance id>/<host>:<port>`, job-m9st); the session is recorded on the account's record.
    pub aws_ssm: Option<String>,
    /// What the core forwards a web panel on a private Compute Engine instance to through IAP TCP forwarding
    /// (`<zone>/<instance>:<port>`, job-3ie8); the session is recorded on the project's record.
    pub gcp_iap: Option<String>,
    /// What the core forwards a web panel on a private Azure VM to through an Azure Bastion tunnel
    /// (`<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`, job-jh8v); the session is recorded on the
    /// subscription's record.
    pub azure_bastion: Option<String>,
    /// The serial port of the core's computer, by its stable name, and the settings of the line (`9600 8N1`).
    pub serial_port: Option<String>,
    pub line: Option<String>,
    /// Serial: whether the port signalled "ready" (DTR and RTS).
    pub ready_lines: Option<bool>,
}

/// A failure of a source's command channel: the kind word (`no_worker`, `paused`, `held_by_other_conversation`,
/// `timeout`, ...) and the message for the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFail {
    pub kind: String,
    pub message: String,
}

/// The output of one PowerShell command a source ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsOutput {
    /// As the host printed it, NOT redacted: the knowledge base redacts it and raises the incidents.
    pub output: String,
    pub exit_code: Option<i32>,
}

/// The sessions of one protocol.
pub trait SessionSource: Send + Sync {
    /// `rdp`, `vnc`, `web`, `telnet` or `serial`: the word agents and the facts use.
    fn protocol(&self) -> &'static str;
    /// The names of the open sessions.
    fn sessions(&self) -> Vec<String>;
    /// The sessions `who` holds now.
    fn held_by(&self, who: &ConversationId) -> Vec<String>;
    /// The conversation that holds the named session now; `None` when none does, or the source cannot say. A host that such a
    /// session reaches for the first time is recorded in the workspace of that conversation.
    fn holder(&self, _session: &str) -> Option<ConversationId> {
        None
    }
    /// The conversation that opened the named session, also when it holds it no longer; `None` for the person's session, or when
    /// the source cannot say.
    fn opener(&self, session: &str) -> Option<ConversationId> {
        self.holder(session)
    }
    /// Whether the named session is the person's own (opened from the window, in the person's custody): `Some(delegate)`,
    /// where `delegate` is the conversation the person handed it to; `None` for an agent's session or no such session.
    /// The knowledge tools read nothing of a person session (its far end names the host the person is working on) for
    /// a conversation other than the delegate (design job-w646.1, 7.1).
    fn person_custody(&self, _session: &str) -> Option<Option<ConversationId>> {
        None
    }
    /// The far end of the named session; `None` when there is no such session.
    fn far_end(&self, session: &str) -> Option<FarEnd>;
    /// The registry host (its id) the person chose when opening the named session in the window, as the session keeps it;
    /// `None` for an agent's session, a session opened by address, or no such session. Its way in is recorded on that host
    /// ([`crate::KnowledgeLayer::record_session_connection`], job-9joi): a panel's origin or a VNC server's address is often
    /// none the registry has seen the host at, and the person's choice says which host it is.
    fn chosen_host(&self, _session: &str) -> Option<String> {
        None
    }
    /// How the named session came in, for the access entry it used; `None` when the source cannot say. Called after a
    /// successful login, never for a session that is still connecting.
    fn connection(&self, _session: &str) -> Option<Connection> {
        None
    }
    /// The fixed audit key of the session, for the records of the knowledge layer.
    fn session_key(&self, _session: &str) -> Option<String> {
        None
    }
    /// Whether [`SessionSource::run_powershell`] is available: the Windows collectors run through it.
    fn runs_powershell(&self) -> bool {
        false
    }
    /// Runs one read-only PowerShell command for `kb_collect` with the source's checks (lease, pause, guard without an
    /// approval: a command the guard would hold is refused), recorded with `tool` and `label`.
    fn run_powershell<'a>(&'a self, _who: &'a ConversationId, _session: &'a str, _command: &'a str, _timeout: Duration, _tool: &'static str, _label: &'a str) -> BoxFuture<'a, Result<PsOutput, SourceFail>> {
        Box::pin(async { Err(SourceFail { kind: "unsupported".into(), message: "This session runs no commands.".into() }) })
    }
}

/// The rule by which an address names a host. The registry has it, because the question whether an agent may connect to an
/// address uses the same one.
pub use partnerit_systems::host_part;

/// A name or address of this computer (`localhost`, `127.0.0.0/8`, `::1`): no host of the registry.
pub fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || h == "::1" || h.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_loopback())
}

/// An SSH host-key fingerprint as `ssh` printed it and the SSH layer keeps it (`SHA256:<digest> (<algorithm>)`).
pub fn parse_ssh_fingerprint(shown: &str) -> Option<Fingerprint> {
    let shown = shown.trim();
    let (value, algorithm) = match shown.split_once(" (") {
        Some((v, rest)) => (v.trim(), rest.trim_end_matches(')').trim()),
        None => (shown, "unknown"),
    };
    Fingerprint::new(FingerprintKind::SshHostKey, algorithm, value).ok()
}

/// The registry's fingerprint of an RDP server certificate from its SHA-256 in hexadecimal. The value is
/// `SHA256:<lower-case hex>`, the form `partnerit-rdp` parses back; the algorithm label is `x509`.
pub fn rdp_certificate_fingerprint(sha256_hex: &str) -> Option<Fingerprint> {
    let hex = sha256_hex.trim().to_ascii_lowercase();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Fingerprint::new(FingerprintKind::RdpCertificate, "x509", &format!("SHA256:{hex}")).ok()
}

/// The far end of an RDP session: the certificate, the computer name it names and the address reached.
pub fn rdp_far_end(host: &str, port: u16, server_name: Option<&str>, certificate_sha256_hex: &str) -> FarEnd {
    match rdp_certificate_fingerprint(certificate_sha256_hex) {
        Some(fp) => FarEnd::Evidence { evidence: Evidence::new(host, port, server_name, vec![fp]), what: "the RDP server's certificate".into() },
        None => FarEnd::Unknown { reason: "the RDP server's certificate could not be read".into() },
    }
}

/// The far end of an RDP session whose server showed the certificate of its Microsoft Entra device. That certificate is a new one
/// each day, so the device, which stays, stands in place of the certificate: `device` is `partnerit_rdp::EntraDevice::fingerprint` in hexadecimal.
pub fn rdp_device_far_end(host: &str, port: u16, server_name: Option<&str>, device: &str) -> FarEnd {
    match Fingerprint::new(FingerprintKind::RdpCertificate, Fingerprint::ENTRA_DEVICE, &format!("SHA256:{device}")) {
        Ok(fp) => FarEnd::Evidence { evidence: Evidence::new(host, port, server_name, vec![fp]), what: "the RDP server's Entra device".into() },
        Err(_) => FarEnd::Unknown { reason: "the RDP server's Entra device could not be read".into() },
    }
}

/// The far end of a VNC session through an SSH tunnel: to a server on the tunnel's own host, that host's SSH key; to
/// another machine, that machine's address as the SSH host sees it. `ssh_target` is `account@host:port`, `remote` is
/// `host:port`. A direct session is [`vnc_direct_far_end`]; `None` is a session whose address is not known.
pub fn vnc_far_end(tunnel: Option<(&str, &str, &[String])>) -> FarEnd {
    let Some((ssh_target, remote, fingerprints)) = tunnel else {
        // Until job-9joi every session without a tunnel was taken for one on the core's own computer, so a direct session
        // to a host of the registry was never matched (and recorded no way in).
        return FarEnd::Unknown { reason: "the VNC server's address is not known".into() };
    };
    let remote_host = host_part(remote).unwrap_or_default();
    if remote_host.is_empty() || is_loopback(&remote_host) {
        let at = ssh_target.rsplit_once('@').map_or(ssh_target, |(_, h)| h);
        let (host, port) = match at.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h.trim_start_matches('[').trim_end_matches(']'), p.parse().unwrap_or(22)),
            _ => (at, 22),
        };
        let fps: Vec<Fingerprint> = fingerprints.iter().filter_map(|f| parse_ssh_fingerprint(f)).collect();
        if fps.is_empty() {
            return FarEnd::Unknown { reason: format!("the host key of the tunnel's SSH host {at} could not be read") };
        }
        return FarEnd::Evidence { evidence: Evidence::new(host, port, None, fps), what: format!("the host key of the tunnel's SSH host {at}") };
    }
    FarEnd::Address { host: remote_host, what: format!("the VNC server's address {remote} as the tunnel's SSH host {ssh_target} sees it") }
}

/// The far end of a direct VNC session (no tunnel): the address connected to, matched like a web page's origin. A loopback
/// address is the core's own computer, which is not a host of the registry. VNC shows no fingerprint of the server.
pub fn vnc_direct_far_end(host: &str) -> FarEnd {
    match host_part(host) {
        None => FarEnd::Unknown { reason: "the VNC server's address is not known".into() },
        Some(h) if is_loopback(&h) => FarEnd::Unknown { reason: "the VNC server runs on the core's own computer, which is not a host of the registry".into() },
        Some(h) => FarEnd::Address { what: format!("the VNC server's address {host}"), host: h },
    }
}

/// The far end of a Telnet console: the address connected to. Telnet shows nothing that identifies the machine.
pub fn telnet_far_end(host: &str, port: u16) -> FarEnd {
    match host_part(host) {
        None => FarEnd::Unknown { reason: "the Telnet server's address is not known".into() },
        Some(h) if is_loopback(&h) => FarEnd::Unknown { reason: "the Telnet server runs on the core's own computer, which is not a host of the registry".into() },
        // A console server gives each device behind it a port of its own: its address is none of theirs.
        Some(_) if port != 23 => FarEnd::Unknown { reason: format!("port {port} of {host} may be a console server's port for another device: only the user knows which one") },
        Some(h) => FarEnd::Address { what: format!("the Telnet server's address {host}"), host: h },
    }
}

/// The far end of a web session: the host of the current page's origin.
pub fn web_far_end(origin: &str) -> FarEnd {
    let o = origin.trim().to_ascii_lowercase();
    if !(o.starts_with("http://") || o.starts_with("https://")) {
        return FarEnd::Unknown { reason: "the session has no web page open".into() };
    }
    match host_part(origin) {
        None => FarEnd::Unknown { reason: "the session has no page open".into() },
        Some(h) if is_loopback(&h) => FarEnd::Unknown { reason: format!("the page {origin} is served by the core's own computer, which is not a host of the registry") },
        Some(h) => FarEnd::Address { host: h, what: format!("the page's origin {origin}") },
    }
}

/// The far end of a web session that reaches its panel through an SSH tunnel (`via`, job-vygv). `tunnel` is the SSH
/// end (`account@host:port`), the panel's `host:port` as the SSH host sees it, and the host-key fingerprints `ssh`
/// accepted. A panel on the SSH host's own loopback is that host, known by its host key, as for a tunnelled VNC server
/// ([`vnc_far_end`]); any other is the page's origin, matched by the panel's own name ([`web_far_end`]), which the
/// browser kept.
pub fn web_far_end_via(origin: &str, tunnel: Option<(&str, &str, &[String])>) -> FarEnd {
    let Some((ssh_target, remote, fingerprints)) = tunnel else { return web_far_end(origin) };
    let remote_host = host_part(remote).unwrap_or_default();
    if remote_host.is_empty() || is_loopback(&remote_host) {
        return match vnc_far_end(Some((ssh_target, remote, fingerprints))) {
            FarEnd::Evidence { evidence, what } => FarEnd::Evidence { evidence, what: format!("{what}, which serves the page {origin} on its own loopback") },
            other => other,
        };
    }
    match web_far_end(origin) {
        FarEnd::Unknown { .. } if is_loopback(&host_part(origin).unwrap_or_default()) => {
            FarEnd::Address { host: remote_host, what: format!("the panel's address {remote} as the tunnel's SSH host {ssh_target} sees it") }
        }
        FarEnd::Address { host, what } => FarEnd::Address { host, what: format!("{what}, reached through the SSH tunnel through {ssh_target}") },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As at the owner's server (2026-12-29): the host was added by its address and name; the first Entra connection made a second
    /// record named by the device id, and the certificate was another one the next day.
    #[test]
    fn an_entra_device_is_the_host_added_by_its_name_also_the_next_day() {
        let dir = tempfile::tempdir().unwrap();
        let registry = partnerit_systems::Registry::open(dir.path()).unwrap();
        let added = registry.create_host(&Evidence::new("192.0.2.7", 33893, Some("SRV01"), vec![])).unwrap();
        let at = |host: &str, name: &str| match rdp_device_far_end(host, 33893, Some(name), &"ab".repeat(32)) {
            FarEnd::Evidence { evidence, .. } => evidence,
            other => panic!("{other:?}"),
        };
        for name in ["SRV01", "SRV01.example.test"] {
            let seen = registry.observe(&at("192.0.2.7", name)).unwrap();
assert!(matches!(&seen, partnerit_systems::Observation::Known { host, .. } if host.id == added.id), "{seen:?}");
        }
        assert_eq!(registry.hosts().len(), 1);
        // The id is public: a server at another address that shows it is not that host (security audit of v0.3.4).
        assert!(matches!(registry.lookup(&at("198.51.100.9", "SRV01")), partnerit_systems::Lookup::Unknown));
        assert!(matches!(registry.observe(&at("198.51.100.9", "SRV01")).unwrap(), partnerit_systems::Observation::New { host } if host.id != added.id));
        assert!(matches!(registry.lookup(&at("192.0.2.7", "SRV01")), partnerit_systems::Lookup::Known { host } if host.id == added.id));
    }

    #[test]
    fn host_parts() {
        assert_eq!(host_part("https://Panel.Example.test:8443/login?x=1").as_deref(), Some("panel.example.test"));
        assert_eq!(host_part("web01.example.test:22").as_deref(), Some("web01.example.test"));
        assert_eq!(host_part("[fd00::5]:3389").as_deref(), Some("fd00::5"));
        assert_eq!(host_part("fd00::5").as_deref(), Some("fd00::5"));
        assert_eq!(host_part("admin@10.0.0.5:22").as_deref(), Some("10.0.0.5"));
        assert_eq!(host_part(""), None);
        assert!(is_loopback("127.0.0.1") && is_loopback("localhost") && is_loopback("[::1]") && !is_loopback("10.0.0.1"));
    }

    #[test]
    fn far_ends() {
        let hex = "ab".repeat(32);
        match rdp_far_end("Win11.example.test", 3389, Some("WIN11"), &hex) {
            FarEnd::Evidence { evidence, .. } => {
                assert_eq!(evidence.address, "win11.example.test:3389");
                assert_eq!(evidence.machine_name.as_deref(), Some("WIN11"));
                assert_eq!(evidence.fingerprints[0].kind, FingerprintKind::RdpCertificate);
                assert_eq!(evidence.fingerprints[0].value, format!("SHA256:{hex}"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(rdp_far_end("h", 3389, None, "nothex"), FarEnd::Unknown { .. }));
        let fps = vec!["SHA256:FaKeKeYfOrTeStS0nLy (ED25519)".to_string()];
        match vnc_far_end(Some(("admin@web01.example.test:2222", "localhost:5901", &fps))) {
            FarEnd::Evidence { evidence, .. } => {
                assert_eq!(evidence.address, "web01.example.test:2222");
                assert_eq!(evidence.machine_name, None);
                assert_eq!((evidence.fingerprints[0].kind, evidence.fingerprints[0].algorithm.as_str()), (FingerprintKind::SshHostKey, "ED25519"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(vnc_far_end(Some(("admin@jump:22", "10.0.0.7:5900", &fps))), FarEnd::Address { host, .. } if host == "10.0.0.7"));
        assert!(matches!(vnc_far_end(None), FarEnd::Unknown { .. }));
        assert!(matches!(vnc_direct_far_end("VNC01.example.test"), FarEnd::Address { host, .. } if host == "vnc01.example.test"));
        assert!(matches!(vnc_direct_far_end("10.0.0.9"), FarEnd::Address { host, .. } if host == "10.0.0.9"));
        assert!(matches!(vnc_direct_far_end("127.0.0.1"), FarEnd::Unknown { .. }) && matches!(vnc_direct_far_end("localhost"), FarEnd::Unknown { .. }));
        assert!(matches!(vnc_direct_far_end(""), FarEnd::Unknown { .. }));
        assert!(matches!(telnet_far_end("sw01.example.test", 23), FarEnd::Address { host, .. } if host == "sw01.example.test"));
        assert!(matches!(telnet_far_end("sw01.example.test", 2001), FarEnd::Unknown { .. }) && matches!(telnet_far_end("127.0.0.1", 23), FarEnd::Unknown { .. }));
        assert!(matches!(web_far_end("https://grafana.example.test"), FarEnd::Address { host, .. } if host == "grafana.example.test"));
        assert!(matches!(web_far_end("http://127.0.0.1:3000"), FarEnd::Unknown { .. }));
        assert!(matches!(web_far_end("about:blank"), FarEnd::Unknown { .. }));
        assert!(matches!(web_far_end("null"), FarEnd::Unknown { .. }));
    }

    #[test]
    fn tunnelled_web_far_ends() {
        let fp = vec!["SHA256:FaKeKeYfOrTeStS0nLy (ED25519)".to_string()];
        // The panel on the SSH host's own loopback: that host, by its key.
        match web_far_end_via("https://panel.internal.example.test", Some(("tester@bastion.example.test:22", "localhost:8443", &fp))) {
            FarEnd::Evidence { evidence, what } => {
                assert_eq!(evidence.address, "bastion.example.test:22");
                assert!(what.contains("panel.internal.example.test"), "{what}");
            }
            other => panic!("{other:?}"),
        }
        // A panel elsewhere: its own name, which the browser kept.
        match web_far_end_via("https://panel.internal.example.test", Some(("tester@bastion.example.test:22", "panel.internal.example.test:443", &fp))) {
            FarEnd::Address { host, what } => assert!(host == "panel.internal.example.test" && what.contains("bastion.example.test"), "{host} {what}"),
            other => panic!("{other:?}"),
        }
        // A loopback URL forwarded to another host: that host as the SSH host sees it.
        match web_far_end_via("https://localhost:8443", Some(("tester@bastion.example.test:22", "10.0.0.7:443", &fp))) {
            FarEnd::Address { host, .. } => assert_eq!(host, "10.0.0.7"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(web_far_end_via("https://panel.example.test", None), FarEnd::Address { .. }));
    }
}
