//! The check of a recorded access entry and the probe of the default ports (job-w646.10, design `direct-connect.md`
//! sections 3.5 and 10, owner's decision 9). Both connect from the core these services run in (the window reaches the
//! chosen core with `coreId`, so a jumphost core probes from the jumphost), read the protocol's greeting and send
//! nothing a login needs: no credential, no redirect followed, short timeouts. Neither writes a fact.
//!
//! This is a module of the services and not of `partnerit-kb-tools`: it opens TCP connections (tokio, TLS), writes
//! the audit records and keeps per-core state, none of which the knowledge-base tools do.
//!
//! # Commands
//!
//! - `access_check {hostId, protocol, id}` → `{host_id, protocol, entry, target, last_check: LastCheck | null,
//!   checked: bool}`. Checks one recorded entry (also a retired one). `target` is `address:port` or, for web, the
//!   origin and path. `LastCheck = {status, detail, date, target, core}`: `status` is `answers` (the greeting of the
//!   entry's protocol), `other` (something answered, but not as that protocol) or `no_answer` (refused, unreachable,
//!   timed out); `detail` is the greeting in a few words ("SSH-2.0-OpenSSH_9.2", "RDP, NLA (CredSSP)", "RFB 3.8",
//!   "HTTP 200, title: Cockpit, certificate: CN=host"); `date` is UTC RFC 3339; `core` is `<account>@<computer>
//!   (<instance>)`. The result is stored per core in `<data dir>/access-probe.json` and returned by `host_access` as
//!   `last_check` of the entry (while its target is unchanged). A VNC or web entry with a tunnel is not checked from
//!   here: `checked: false`, `last_check: null`. A Telnet entry is checked by a TCP connection to its port (23 by default):
//!   `answers` when the server negotiates an option or shows a login or a prompt; `other` when it stays silent, which a
//!   console server does while its device is quiet; the server's option requests are not answered. A serial entry is not opened (opening a port can reset a
//!   board): `answers` says that the port is in this core's list, with what the system says of the adapter; a port of
//!   another core's computer is not checked from here (`checked: false`). `target` is the port. Errors: `kb_unknown_host`, `kb_access_unknown_entry`,
//!   `access_check_unsupported` (a protocol other than ssh, rdp, vnc, web, telnet, serial), `access_check_no_target` (no address, or
//!   a web entry without a URL), `kb_invalid`.
//! - `access_probe_defaults {hostId, protocols?, auto?}` → `{host_id, core, auto, skipped, probe, probed_at,
//!   results:[{address, port, protocol, status, detail}], suggestions:[Suggestion]}`. Reads the greeting on ports
//!   22 (ssh), 3389 (rdp) and 5900 (vnc) of the host's recorded addresses (at most 8, newest first); `protocols`
//!   narrows the ports. A `Suggestion = {protocol, address, port, id, detail, set}` is a port that answers as its
//!   protocol while the host has no entry (retired ones do not count) for that protocol and port; `set` is the
//!   argument object for `kb_access_set` (`{hostId, protocol, id, address, port, basis}`) with the basis "checked
//!   from <core> on <date>". Nothing is written here: the person confirms. `outcome` says what the probe came to, so
//!   the page need not guess from an empty `suggestions` (job-w646.19): `found`, `known_only` (ports answered, but the
//!   host has an entry for each), `unresolved` (no name resolved from this core: `results` say why), `no_address`,
//!   `nothing_answered`, or `skipped`. A host name is looked up as `ssh -G` would (an alias of the ssh configuration
//!   gives its `HostName`); the result keeps the recorded name. With `auto: true` the command probes
//!   only when `host_access` says `probe: "pending"` and no probe of the host runs: otherwise `skipped: true` with
//!   `results` and `suggestions` empty and no connection made.
//! - `host_access` (module `access`) gains, per entry, `last_check`, and at the top `probe: "pending"|"done"` and
//!   `probed_at: string|null`. Contract for the window: when it shows a host's access entries and `probe` is
//!   `pending`, it calls `access_probe_defaults {hostId, auto: true}` once, then shows `suggestions` (or reads
//!   `host_access` again). A probe of any kind (automatic or by request) turns `probe` to `done` for that host on this
//!   core, for good: the automatic one does not repeat.
//!
//! # Through another core (job-w646.15)
//!
//! Host ids belong to one core's registry, so `access_check` and `access_probe_defaults` run only on the core that
//! lists the host. To check or probe from another core (design section 5: the person chose it for the connection), the
//! window sends that core the address and not the host id, and brings the findings back to the core that lists the host:
//! - `access_check_target {protocol, address?, port?, display?, url?, viaTunnel?, serialPort?}` → `{protocol, target, checked,
//!   last_check}`: the check of `access_check`, from the core it is sent to, for what the entry says. It reads no
//!   registry and stores nothing; the window shows `last_check` with the entry.
//! - `access_probe_target {addresses, protocols?}` → `{core, results}`: the probe of the default ports for at most 8
//!   given addresses, from the core it is sent to, and nothing else. No address: `access_probe_no_address`.
//! - `access_probe_suggest {hostId, core, results}` (sent to the core that lists the host) → `Probed`: the suggestions
//!   for the host's entries from those results (`core` goes into their basis), and the host counts as probed.
//!   Only results of the default ports are taken.
//!
//! # Audit
//!
//! `access_checked` (`{core, protocol, entry, target, status, detail}`) and `access_probed` (`{core, auto,
//! addresses, ports:[{address, port, status, protocol}]}`), written for the user with the host in the record's own
//! field. The greeting's text is shortened and passes the audit writer's redaction. A skipped automatic probe writes
//! nothing.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use partnerit_feed::partnerit_kb::{default_access_id, AccessEntry, Kb};
use partnerit_feed::partnerit_systems::{Host, Registry};
use partnerit_kb_tools::sources::host_part;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{DigitallySignedStruct, SignatureScheme};

use crate::access::{audit, audit_without_host, find, host_of};
use crate::error::ApiError;
use crate::kb_view::{context, detail};
use crate::rt;
use crate::services::Services;

pub const CHECKED: &str = "access_checked";
pub const PROBED: &str = "access_probed";

const STATE_FILE: &str = "access-probe.json";
/// The default ports and the protocol each is read as.
const DEFAULT_PORTS: [(u16, &str); 3] = [(22, "ssh"), (3389, "rdp"), (5900, "vnc")];
/// At most this many addresses of a host are probed.
const MAX_ADDRESSES: usize = 8;
/// The longest greeting text kept.
const DETAIL_MAX: usize = 100;
/// The most bytes of an HTTP answer read.
const HTTP_CAP: usize = 32 * 1024;

/// How long to wait; tests shorten it.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub read: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts { connect: Duration::from_secs(3), read: Duration::from_secs(3) }
    }
}

// ---- greetings and their parsers

/// How an RDP server answered the X.224 connection request (which offered TLS and NLA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpSecurity {
    /// Standard RDP security: no TLS, no NLA.
    Standard,
    /// TLS without NLA.
    Tls,
    /// NLA (CredSSP), also with early user authorization.
    Nla,
    /// The server refused the negotiation with this code (`RDP_NEG_FAILURE`).
    Failure(u32),
}

impl RdpSecurity {
    fn text(self) -> String {
        match self {
            RdpSecurity::Standard => "RDP, standard security (no NLA)".into(),
            RdpSecurity::Tls => "RDP, TLS without NLA".into(),
            RdpSecurity::Nla => "RDP, NLA (CredSSP)".into(),
            RdpSecurity::Failure(1) => "RDP, the server requires TLS".into(),
            RdpSecurity::Failure(2) => "RDP, the server does not allow TLS".into(),
            RdpSecurity::Failure(5) => "RDP, the server requires NLA".into(),
            RdpSecurity::Failure(n) => format!("RDP, negotiation refused (code {n})"),
        }
    }
}

/// What a port said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Ssh { banner: String },
    Rdp { security: RdpSecurity },
    Rfb { version: String },
    /// A Telnet server: it negotiated options, or showed text that looks like a login or a prompt.
    Telnet { shown: String },
    /// The serial port is there.
    SerialPort { adapter: String },
    Http { status: u16, title: Option<String>, certificate: Option<String> },
    /// Connected, but the greeting is not the protocol asked for (or there was none).
    Other { note: String },
    /// No connection: refused, unreachable, timed out.
    NoAnswer { reason: String },
}

impl Reply {
    /// The protocol the greeting belongs to (`web` for any HTTP answer).
    pub fn protocol(&self) -> Option<&'static str> {
        match self {
            Reply::Ssh { .. } => Some("ssh"),
            Reply::Rdp { .. } => Some("rdp"),
            Reply::Rfb { .. } => Some("vnc"),
            Reply::Http { .. } => Some("web"),
            Reply::Telnet { .. } => Some("telnet"),
            Reply::SerialPort { .. } => Some("serial"),
            Reply::Other { .. } | Reply::NoAnswer { .. } => None,
        }
    }

    fn text(&self) -> String {
        match self {
            Reply::Ssh { banner } => banner.clone(),
            Reply::Rdp { security } => security.text(),
            Reply::Rfb { version } => version.clone(),
            Reply::Http { status, title, certificate } => {
                let mut s = format!("HTTP {status}");
                if let Some(t) = title {
                    s.push_str(&format!(", title: {t}"));
                }
                if let Some(c) = certificate {
                    s.push_str(&format!(", certificate: {c}"));
                }
                s
            }
            Reply::Telnet { shown } if shown.is_empty() => "Telnet".into(),
            Reply::Telnet { shown } => format!("Telnet: {shown}"),
            Reply::SerialPort { adapter } => adapter.clone(),
            Reply::Other { note } => note.clone(),
            Reply::NoAnswer { reason } => reason.clone(),
        }
    }
}

/// A greeting shortened to one line of printable text.
fn clean(text: &str) -> String {
    let one: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    one.chars().take(DETAIL_MAX).collect()
}

/// The SSH identification line (`SSH-2.0-OpenSSH_9.2`): the first line that starts `SSH-<digits>.<digits>-`; a server
/// may send other lines before it (RFC 4253 section 4.2).
pub fn parse_ssh(bytes: &[u8]) -> Option<String> {
    for line in bytes.split(|b| *b == b'\n') {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end_matches('\r');
        let Some(rest) = line.strip_prefix("SSH-") else { continue };
        let Some((version, _)) = rest.split_once('-') else { continue };
        let Some((major, minor)) = version.split_once('.') else { continue };
        if !major.is_empty() && !minor.is_empty() && major.bytes().all(|b| b.is_ascii_digit()) && minor.bytes().all(|b| b.is_ascii_digit()) {
            return Some(clean(line));
        }
    }
    None
}

/// The RFB protocol version line, 12 bytes (`RFB 003.008\n`), as `RFB 3.8`.
pub fn parse_rfb(bytes: &[u8]) -> Option<String> {
    let line = bytes.get(..12)?;
    let rest = line.strip_prefix(b"RFB ")?;
    if rest[3] != b'.' || rest[7] != b'\n' || !rest[..3].iter().chain(&rest[4..7]).all(u8::is_ascii_digit) {
        return None;
    }
    let num = |s: &[u8]| String::from_utf8_lossy(s).trim_start_matches('0').to_string();
    let (major, minor) = (num(&rest[..3]), num(&rest[4..7]));
    Some(format!("RFB {}.{}", if major.is_empty() { "0" } else { &major }, if minor.is_empty() { "0" } else { &minor }))
}

/// The X.224 connection request of an RDP client that offers TLS and NLA (`PROTOCOL_SSL | PROTOCOL_HYBRID`), without
/// routing token or cookie: TPKT (19 bytes), the X.224 header, `RDP_NEG_REQ`.
const RDP_REQUEST: [u8; 19] = [0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00];

/// The X.224 connection confirm of an RDP server: TPKT, a `CC` TPDU, and the `RDP_NEG_RSP` (the protocol it selected)
/// or `RDP_NEG_FAILURE` that may follow. A confirm without negotiation data is standard security.
pub fn parse_rdp_confirm(bytes: &[u8]) -> Option<RdpSecurity> {
    if bytes.len() < 11 || bytes[0] != 0x03 || bytes[1] != 0x00 || bytes[5] & 0xf0 != 0xd0 {
        return None;
    }
    let total = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if bytes.len() >= 19 && total >= 19 {
        let value = u32::from_le_bytes([bytes[15], bytes[16], bytes[17], bytes[18]]);
        match bytes[11] {
            0x02 => {
                return Some(match value {
                    0 => RdpSecurity::Standard,
                    1 | 4 => RdpSecurity::Tls,
                    _ => RdpSecurity::Nla,
                })
            }
            0x03 => return Some(RdpSecurity::Failure(value)),
            _ => {}
        }
    }
    Some(RdpSecurity::Standard)
}

/// The status and the title of an HTTP answer (`HTTP/1.1 200 OK`, then `<title>` in the first bytes of the body).
pub fn parse_http(bytes: &[u8]) -> Option<(u16, Option<String>)> {
    let text = String::from_utf8_lossy(bytes);
    let first = text.lines().next()?;
    let rest = first.strip_prefix("HTTP/")?;
    let mut parts = rest.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok().filter(|s| (100..=599).contains(s))?;
    let body = text.split_once("\r\n\r\n").or_else(|| text.split_once("\n\n")).map_or("", |(_, b)| b);
    Some((status, title_of(body)))
}

fn title_of(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    // The ASCII lower-casing keeps byte offsets, so the indexes of `lower` are valid in `body`.
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title = clean(&body[start..end]);
    (!title.is_empty()).then_some(title)
}

// ---- the network readers

/// Reads until `done` accepts what is there, the peer closes, `cap` bytes are read or `limit` passes. A timeout after
/// some bytes is not an error: what was read is returned.
async fn read_until<S: AsyncRead + Unpin>(stream: &mut S, cap: usize, limit: Duration, done: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + limit;
    let mut chunk = [0u8; 2048];
    while buf.len() < cap && !done(&buf) {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n.min(cap - buf.len())]),
        }
    }
    buf
}

/// The reason of a name that does not resolve from this core (job-w646.19): the probe says so, instead of the same
/// "no answer" a closed port gets.
pub const NOT_RESOLVED: &str = "the name does not resolve from this core";

async fn open(address: &str, port: u16, timeouts: Timeouts) -> Result<TcpStream, String> {
    let addrs: Vec<std::net::SocketAddr> = match tokio::time::timeout(timeouts.connect, tokio::net::lookup_host((address, port))).await {
        Ok(Ok(found)) => found.collect(),
        Ok(Err(_)) => return Err(NOT_RESOLVED.to_string()),
        Err(_) => return Err("timed out resolving the name".to_string()),
    };
    if addrs.is_empty() {
        return Err(NOT_RESOLVED.to_string());
    }
    match tokio::time::timeout(timeouts.connect, TcpStream::connect(&addrs[..])).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(match e.kind() {
            io::ErrorKind::ConnectionRefused => "connection refused".to_string(),
            io::ErrorKind::TimedOut => "timed out".to_string(),
            _ => clean(&e.to_string()),
        }),
        Err(_) => Err("timed out".to_string()),
    }
}

/// An SSH server speaks first.
async fn greet_ssh(mut s: TcpStream, t: Timeouts) -> Reply {
    let got = read_until(&mut s, 512, t.read, |b| parse_ssh(b).is_some() && b.contains(&b'\n')).await;
    match parse_ssh(&got) {
        Some(banner) => Reply::Ssh { banner },
        None => other_than("ssh", &got),
    }
}

/// A VNC server speaks first.
async fn greet_rfb(mut s: TcpStream, t: Timeouts) -> Reply {
    let got = read_until(&mut s, 12, t.read, |b| b.len() >= 12).await;
    match parse_rfb(&got) {
        Some(version) => Reply::Rfb { version },
        None => other_than("vnc", &got),
    }
}

/// A Telnet server asks for its options, or shows its login, without being asked. Its requests are not answered: the check
/// sends nothing.
async fn greet_telnet(mut s: TcpStream, t: Timeouts) -> Reply {
    let got = read_until(&mut s, 2048, t.read, |b| b.ends_with(b": ") || b.ends_with(b"> ") || b.ends_with(b"# ")).await;
    match parse_telnet(&got) {
        Some(shown) => Reply::Telnet { shown },
        None => other_than("telnet", &got),
    }
}

/// What a Telnet server showed, in one line and without its commands; `None` when these bytes are no Telnet server's.
pub fn parse_telnet(bytes: &[u8]) -> Option<String> {
    let negotiates = bytes.windows(2).any(|w| w[0] == 255 && (250..=254).contains(&w[1]));
    let text = partnerit_console::telnet::Telnet::new((80, 24)).receive(bytes).output;
    let text = String::from_utf8_lossy(&text);
    let last = text.trim_end().rsplit(['\r', '\n']).next().unwrap_or("").trim();
    let asks = last.len() <= 80 && (last.to_ascii_lowercase().ends_with("login:") || last.ends_with(['>', '#', ':', '$']));
    (negotiates || asks).then(|| clean(&text))
}

async fn greet_rdp(mut s: TcpStream, t: Timeouts) -> Reply {
    if s.write_all(&RDP_REQUEST).await.is_err() {
        return Reply::Other { note: "connected, but the connection closed before an answer".into() };
    }
    let got = read_until(&mut s, 256, t.read, |b| b.len() >= 4 && b.len() >= u16::from_be_bytes([b[2], b[3]]) as usize).await;
    match parse_rdp_confirm(&got) {
        Some(security) => Reply::Rdp { security },
        None => other_than("rdp", &got),
    }
}

fn other_than(protocol: &str, got: &[u8]) -> Reply {
    if got.is_empty() {
        Reply::Other { note: format!("connected, no {protocol} greeting") }
    } else {
        Reply::Other { note: format!("connected, the greeting is not {protocol}: {}", clean(&String::from_utf8_lossy(&got[..got.len().min(40)]))) }
    }
}

/// An address and the way a web entry is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl WebUrl {
    /// `http://` or `https://`, a host (or `[v6]`), an optional port and path; nothing else (the recorded URL carries
    /// no user information, query or fragment).
    pub fn parse(url: &str) -> Option<WebUrl> {
        let (scheme, rest) = url.trim().split_once("://")?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.contains('@') || path.contains(['?', '#', ' ', '\r', '\n']) {
            return None;
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']')?;
            (h, after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        let port = match port {
            Some(p) => p.parse().ok().filter(|p| *p != 0)?,
            None if tls => 443,
            None => 80,
        };
        (!host.is_empty()).then(|| WebUrl { tls, host: host.to_ascii_lowercase(), port, path: path.to_string() })
    }

    /// `scheme://host:port/path`, for the record.
    fn text(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        format!("{}://{host}:{}{}", if self.tls { "https" } else { "http" }, self.port, self.path)
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.tls { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Accepts any certificate: a check reads the greeting and sends no credential, so trust is not at stake; the
/// subject is shown to the person, who decides. Records the certificate the server presented.
#[derive(Debug)]
struct AcceptAny {
    provider: Arc<rustls::crypto::CryptoProvider>,
    presented: Mutex<Option<Vec<u8>>>,
}

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        *self.presented.lock().unwrap_or_else(|p| p.into_inner()) = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The subject of a DER certificate (`CN=host,O=…`), shortened.
fn subject_of(der: &[u8]) -> Option<String> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(der).ok()?;
    let subject = cert.tbs_certificate().subject().to_string();
    (!subject.is_empty()).then(|| clean(&subject))
}

/// `GET <path>` without credentials, over TLS when the URL is `https`; the answer is not followed.
async fn greet_http<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, url: &WebUrl, certificate: Option<String>, t: Timeouts) -> Reply {
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: PartnerIT-check\r\nAccept: text/html\r\nConnection: close\r\n\r\n", url.path, url.host_header());
    if s.write_all(request.as_bytes()).await.is_err() {
        return Reply::Other { note: "connected, but the connection closed before an answer".into() };
    }
    let got = read_until(&mut s, HTTP_CAP, t.read, |b| {
        let text = String::from_utf8_lossy(b).to_ascii_lowercase();
        text.contains("</title") || text.contains("</head")
    })
    .await;
    match parse_http(&got) {
        Some((status, title)) => Reply::Http { status, title, certificate },
        None => other_than("http", &got),
    }
}

async fn greet_web(tcp: TcpStream, url: &WebUrl, t: Timeouts) -> Reply {
    if !url.tls {
        return greet_http(tcp, url, None, t).await;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(AcceptAny { provider: provider.clone(), presented: Mutex::new(None) });
    let config = match rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions() {
        Ok(b) => b.dangerous().with_custom_certificate_verifier(verifier.clone()).with_no_client_auth(),
        Err(e) => return Reply::Other { note: format!("TLS could not start: {}", clean(&e.to_string())) },
    };
    let Ok(name) = ServerName::try_from(url.host.clone()) else {
        return Reply::Other { note: "the host name is not valid for TLS".into() };
    };
    let handshake = tokio::time::timeout(t.read, tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp)).await;
    let tls = match handshake {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => return Reply::Other { note: format!("connected, TLS failed: {}", clean(&e.to_string())) },
        Err(_) => return Reply::Other { note: "connected, TLS timed out".into() },
    };
    let subject = verifier.presented.lock().unwrap_or_else(|p| p.into_inner()).as_deref().and_then(subject_of);
    greet_http(tls, url, subject, t).await
}

/// What a target is: a port read as one protocol, or a web URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Tcp { protocol: &'static str, address: String, port: u16 },
    Web(WebUrl, String),
    /// A serial port of this core's computer.
    Serial(String),
}

impl Target {
    /// `address:port` or the URL, for the record.
    pub fn text(&self) -> String {
        match self {
            Target::Tcp { address, port, .. } if address.contains(':') => format!("[{address}]:{port}"),
            Target::Tcp { address, port, .. } => format!("{address}:{port}"),
            Target::Web(url, _) => url.text(),
            Target::Serial(port) => port.clone(),
        }
    }
}

/// Connects and reads the greeting of `target`.
pub async fn greet(target: &Target, timeouts: Timeouts) -> Reply {
    let (address, port) = match target {
        Target::Tcp { address, port, .. } => (address.as_str(), *port),
        Target::Web(url, _) => (url.host.as_str(), url.port),
        Target::Serial(port) => return find_port(port).await,
    };
    let stream = match open(address, port, timeouts).await {
        Ok(s) => s,
        Err(reason) => return Reply::NoAnswer { reason },
    };
    match target {
        Target::Tcp { protocol: "ssh", .. } => greet_ssh(stream, timeouts).await,
        Target::Tcp { protocol: "rdp", .. } => greet_rdp(stream, timeouts).await,
        Target::Tcp { protocol: "telnet", .. } => greet_telnet(stream, timeouts).await,
        Target::Tcp { .. } => greet_rfb(stream, timeouts).await,
        Target::Serial(_) => unreachable!("answered above"),
        Target::Web(url, _) => greet_web(stream, url, timeouts).await,
    }
}

/// Whether the port is there now. It is not opened: that raises the ready lines, which resets some boards.
async fn find_port(name: &str) -> Reply {
    let wanted = name.to_string();
    let found = rt::spawn_blocking(move || partnerit_console::serial::present(&wanted)).await.ok().flatten();
    match found {
        None => Reply::NoAnswer { reason: "the serial port is not there (the adapter may be unplugged)".into() },
        Some(p) => {
            let mut s = format!("the port is there: {}", p.device);
            if let Some(what) = p.usb.as_ref().and_then(|u| u.product.clone()) {
                s.push_str(&format!(", {what}"));
            }
            if !p.allowed {
                s.push_str(", but the core's account may not open it");
            }
            Reply::SerialPort { adapter: clean(&s) }
        }
    }
}

// ---- state kept per core

/// The result of the last check of an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCheck {
    /// `answers`, `other` or `no_answer`.
    pub status: String,
    pub detail: String,
    /// UTC, RFC 3339.
    pub date: String,
    /// `address:port` or the URL that was checked.
    pub target: String,
    /// `<account>@<computer> (<instance>)`.
    pub core: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StateFile {
    /// `<host id>/<protocol>/<entry id>` → the last check.
    #[serde(default)]
    checks: BTreeMap<String, LastCheck>,
    /// host id → the time its default ports were probed (once per core).
    #[serde(default)]
    probed: BTreeMap<String, String>,
}

/// What this core remembers about checks and probes, in `<data dir>/access-probe.json`.
#[derive(Debug, Clone)]
pub struct ProbeState {
    path: PathBuf,
}

static STATE_LOCK: Mutex<()> = Mutex::new(());
static RUNNING: Mutex<Option<HashSet<String>>> = Mutex::new(None);

impl ProbeState {
    pub fn new(data_dir: &Path) -> ProbeState {
        ProbeState { path: data_dir.join(STATE_FILE) }
    }

    fn load(&self) -> StateFile {
        std::fs::read_to_string(&self.path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    fn update(&self, f: impl FnOnce(&mut StateFile)) -> io::Result<()> {
        let _guard = STATE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.load();
        f(&mut state);
        if let Some(dir) = self.path.parent() {
            crate::services::create_private_dir(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&state).map_err(io::Error::other)?)?;
        std::fs::rename(&tmp, &self.path)
    }

    /// The last check of an entry, kept only while the entry's target is the one that was checked.
    pub fn last_check(&self, host: &str, protocol: &str, id: &str, target: Option<&str>) -> Option<LastCheck> {
        let check = self.load().checks.remove(&format!("{host}/{protocol}/{id}"))?;
        (target.is_none() || target == Some(check.target.as_str())).then_some(check)
    }

    /// Forgets the checks and the probe of a host that was deleted, or whose address a person corrected.
    pub fn forget(&self, host: &str) -> io::Result<()> {
        let prefix = format!("{host}/");
        let state = self.load();
        if !state.probed.contains_key(host) && !state.checks.keys().any(|k| k.starts_with(&prefix)) {
            return Ok(());
        }
        self.update(|s| {
            s.checks.retain(|k, _| !k.starts_with(&prefix));
            s.probed.remove(host);
        })
    }

    #[cfg(test)]
    pub(crate) fn remember_probe(&self, host: &str) {
        self.set_probed(host, "2026-12-16T10:00:00Z").unwrap();
    }

    /// When the default ports of the host were probed from this core.
    pub fn probed_at(&self, host: &str) -> Option<String> {
        self.load().probed.get(host).cloned()
    }

    fn set_check(&self, host: &str, protocol: &str, id: &str, check: LastCheck) -> io::Result<()> {
        self.update(|s| {
            s.checks.insert(format!("{host}/{protocol}/{id}"), check);
        })
    }

    fn set_probed(&self, host: &str, at: &str) -> io::Result<()> {
        self.update(|s| {
            s.probed.insert(host.to_string(), at.to_string());
        })
    }
}

/// The target of an entry as `host_access` shows `last_check`.
pub fn entry_target(entry: &AccessEntry, host: &Host) -> Option<Target> {
    match (entry.protocol.as_str(), &entry.serial_port) {
        // Whatever core has it: only this core's checks are asked for.
        ("serial", Some(p)) => Some(Target::Serial(p.clone())),
        _ => target_of(entry, host, "").ok().flatten(),
    }
}

// ---- the check of an entry

/// UTC now, RFC 3339 with seconds.
fn now_rfc3339() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// The entry's address, else the host's last recorded address.
fn address_of(entry: &AccessEntry, host: &Host) -> Option<String> {
    if let Some(a) = entry.address.as_deref().and_then(host_part) {
        return Some(a);
    }
    host.addresses.iter().max_by(|a, b| a.last_seen.cmp(&b.last_seen)).and_then(|a| host_part(&a.address))
}

fn port_of(value: Option<i64>) -> Result<Option<u16>, ApiError> {
    match value {
        None => Ok(None),
        Some(p) => u16::try_from(p).ok().filter(|p| *p != 0).map(Some).ok_or_else(|| detail("kb_invalid", "the entry's port is not a TCP port")),
    }
}

/// The TCP target of an entry's address: the port, else (VNC) 5900 plus the display, else the protocol's default.
fn tcp_target(protocol: &'static str, address: String, port: Option<i64>, display: Option<i64>, default: u16) -> Result<Target, ApiError> {
    let port = match port_of(port)? {
        Some(p) => p,
        None => match (protocol, port_of(display)?) {
            ("vnc", Some(d)) => 5900u16.checked_add(d).ok_or_else(|| detail("kb_invalid", "the display number is too large"))?,
            _ => default,
        },
    };
    Ok(Target::Tcp { protocol, address, port })
}

/// What to connect to for an entry. `Ok(None)`: an entry that is not checked from here (VNC or a web page through a tunnel, a serial port
/// of another computer than `core`'s).
fn target_of(entry: &AccessEntry, host: &Host, core: &str) -> Result<Option<Target>, ApiError> {
    let no_target = |why: &str| detail("access_check_no_target", why.to_string());
    let tcp = |protocol: &'static str, default: u16| -> Result<Option<Target>, ApiError> {
        let address = address_of(entry, host).ok_or_else(|| no_target("the entry has no address and the host has none recorded"))?;
        Ok(Some(tcp_target(protocol, address, entry.port, entry.display, default)?))
    };
    // The address of such a page is the one its far end sees; from here it would be another machine or nothing.
    let tunnelled = [&entry.via, &entry.kubernetes, &entry.aws_ssm, &entry.gcp_iap, &entry.azure_bastion].iter().any(|t| t.is_some());
    match entry.protocol.as_str() {
        "ssh" => tcp("ssh", 22),
        "rdp" => tcp("rdp", 3389),
        "vnc" | "web" if tunnelled => Ok(None),
        "vnc" => tcp("vnc", 5900),
        "web" => {
            let text = entry.url.as_deref().ok_or_else(|| no_target("a web entry needs a url"))?;
            let url = WebUrl::parse(text).ok_or_else(|| no_target("the entry's url is not an http or https address"))?;
            let shown = url.text();
            Ok(Some(Target::Web(url, shown)))
        }
        "telnet" => tcp("telnet", 23),
        "serial" => {
            let port = entry.serial_port.clone().ok_or_else(|| no_target("the entry names no serial port"))?;
            let here = entry.core.as_deref().is_none_or(|c| crate::console::instance(c) == crate::console::instance(core));
            Ok(here.then_some(Target::Serial(port)))
        }
        _ => Err(ApiError::new("access_check_unsupported")),
    }
}

/// How a reply counts for an entry of `protocol`.
fn judge(protocol: &str, reply: &Reply) -> &'static str {
    match reply {
        Reply::NoAnswer { .. } => "no_answer",
        r if r.protocol() == Some(protocol) => "answers",
        _ => "other",
    }
}

/// The text a check stores: what answered, or why not.
fn detail_of(protocol: &str, status: &str, reply: &Reply) -> String {
    match status {
        "answers" => reply.text(),
        "no_answer" => format!("no answer: {}", reply.text()),
        _ => match reply.protocol() {
            Some(seen) => format!("answers as {seen}, not as {protocol}: {}", reply.text()),
            None => reply.text(),
        },
    }
}

/// The core as `reached_from` names it.
pub fn core_label(core: &partnerit_audit::CoreContext) -> String {
    format!("{}@{} ({})", core.account, core.host, core.instance)
}

/// The outcome of `access_check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Checked {
    pub host_id: String,
    pub protocol: String,
    pub entry: String,
    pub target: Option<String>,
    pub checked: bool,
    pub last_check: Option<LastCheck>,
}

/// Checks one recorded entry from this core and stores the result. Changes no fact.
pub async fn check_entry(registry: &Registry, kb: &Kb, state: &ProbeState, core: &str, host_id: &str, protocol: &str, id: &str, timeouts: Timeouts) -> Result<Checked, ApiError> {
    let host = host_of(registry, host_id)?;
    let protocol = protocol.trim().to_ascii_lowercase();
    let entry = find(kb, &host, &protocol, id).ok_or_else(|| ApiError::new("kb_access_unknown_entry"))?;
    let Some(target) = target_of(&entry, &host, core)? else {
        return Ok(Checked { host_id: host.id, protocol, entry: entry.id, target: None, checked: false, last_check: None });
    };
    let reply = greet(&target, timeouts).await;
    let status = judge(&protocol, &reply);
    let check = LastCheck { status: status.into(), detail: detail_of(&protocol, status, &reply), date: now_rfc3339(), target: target.text(), core: core.to_string() };
    state.set_check(&host.id, &protocol, &entry.id, check.clone()).map_err(|e| detail("kb_error", format!("the result could not be stored: {e}")))?;
    Ok(Checked { host_id: host.id, protocol, entry: entry.id, target: Some(check.target.clone()), checked: true, last_check: Some(check) })
}

/// The outcome of `access_check_target`: the same as [`Checked`] without a host or entry of this core's registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckedTarget {
    pub protocol: String,
    pub target: Option<String>,
    pub checked: bool,
    pub last_check: Option<LastCheck>,
}

/// The address a window sends: a host name or IP address, no scheme, path or space.
fn plain_address(address: &str) -> Result<String, ApiError> {
    let a = address.trim();
    let plain = !a.is_empty() && a.len() <= 253 && a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'));
    match host_part(a) {
        Some(h) if plain => Ok(h),
        _ => Err(detail("kb_invalid", "the address is not a host name or IP address")),
    }
}

/// Checks an address the window names, from this core (job-w646.15, design 3.5 and 5). Host ids belong to one core's
/// registry, so a check through another core than the one that lists the host carries what the entry says (address and
/// port, display or URL) and not the host's id: nothing here reads or writes a registry, a fact or the per-core state.
/// `via_tunnel` (a VNC or web entry with a tunnel) is not checked from here, as `access_check` does not.
pub async fn check_target(core: &str, protocol: &str, address: Option<&str>, port: Option<i64>, display: Option<i64>, url: Option<&str>, via_tunnel: bool, serial_port: Option<&str>, timeouts: Timeouts) -> Result<CheckedTarget, ApiError> {
    let protocol = protocol.trim().to_ascii_lowercase();
    let target = match protocol.as_str() {
        "vnc" | "web" if via_tunnel => None,
        "ssh" | "rdp" | "vnc" | "telnet" => {
            let address = plain_address(address.ok_or_else(|| detail("access_check_no_target", "the entry has no address".to_string()))?)?;
            let (name, default): (&'static str, u16) = match protocol.as_str() {
                "ssh" => ("ssh", 22),
                "rdp" => ("rdp", 3389),
                "telnet" => ("telnet", 23),
                _ => ("vnc", 5900),
            };
            Some(tcp_target(name, address, port, display, default)?)
        }
        "web" => {
            let text = url.ok_or_else(|| detail("access_check_no_target", "a web entry needs a url".to_string()))?;
            let url = WebUrl::parse(text).ok_or_else(|| detail("access_check_no_target", "the entry's url is not an http or https address".to_string()))?;
            let shown = url.text();
            Some(Target::Web(url, shown))
        }
        "serial" => Some(Target::Serial(serial_port.map(str::trim).filter(|p| !p.is_empty()).ok_or_else(|| detail("access_check_no_target", "the entry names no serial port".to_string()))?.to_string())),
        _ => return Err(ApiError::new("access_check_unsupported")),
    };
    let Some(target) = target else {
        return Ok(CheckedTarget { protocol, target: None, checked: false, last_check: None });
    };
    let reply = greet(&target, timeouts).await;
    let status = judge(&protocol, &reply);
    let check = LastCheck { status: status.into(), detail: detail_of(&protocol, status, &reply), date: now_rfc3339(), target: target.text(), core: core.to_string() };
    Ok(CheckedTarget { protocol, target: Some(check.target.clone()), checked: true, last_check: Some(check) })
}

// ---- the probe of the default ports

/// One port of the probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortResult {
    pub address: String,
    pub port: u16,
    pub protocol: String,
    pub status: String,
    pub detail: String,
}

/// A port that answers as its protocol where the host has no entry: the person may confirm it with `kb_access_set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Suggestion {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub id: String,
    pub detail: String,
    /// The arguments of `kb_access_set`.
    pub set: serde_json::Value,
}

/// The outcome of `access_probe_defaults`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Probed {
    pub host_id: String,
    pub core: String,
    pub auto: bool,
    pub skipped: bool,
    /// `pending` or `done` after this call.
    pub probe: &'static str,
    pub probed_at: Option<String>,
    pub results: Vec<PortResult>,
    pub suggestions: Vec<Suggestion>,
    /// What the probe came to, for the page (job-w646.19): `found` (suggestions to show), `known_only` (ports answered
    /// as their protocol, but the host has an entry for each of them), `no_address` (the host has no address to
    /// probe), `unresolved` (no name resolved from this core) or `nothing_answered` (the addresses resolved and no
    /// default port answered). `skipped` for an automatic probe that made no connection.
    pub outcome: &'static str,
}

/// What a probe came to; see [`Probed::outcome`].
fn outcome_of(results: &[PortResult], suggestions: &[Suggestion]) -> &'static str {
    if !suggestions.is_empty() {
        "found"
    } else if results.is_empty() {
        "no_address"
    } else if results.iter().any(|r| r.status == "answers") {
        "known_only"
    } else if results.iter().all(|r| r.status == "no_answer" && r.detail.ends_with(NOT_RESOLVED)) {
        "unresolved"
    } else {
        "nothing_answered"
    }
}

/// The ports that answered as their protocol where the host has no (current) entry for that protocol and port.
fn suggestions_for(results: &[PortResult], existing: &[AccessEntry], own: &[String], host_id: &str, basis: &str) -> Vec<Suggestion> {
    results
        .iter()
        .filter(|r| r.status == "answers")
        .filter(|r| !existing.iter().any(|e| e.protocol == r.protocol && e.port == Some(i64::from(r.port)) && e.address.as_deref().and_then(host_part).is_none_or(|a| a == r.address)))
        .filter_map(|r| {
            let id = default_access_id(&r.protocol, Some(&r.address), Some(i64::from(r.port)), None, None, own)?;
            let set = json!({ "hostId": host_id, "protocol": r.protocol, "id": id, "address": r.address, "port": r.port, "basis": basis });
            Some(Suggestion { protocol: r.protocol.clone(), address: r.address.clone(), port: r.port, id, detail: r.detail.clone(), set })
        })
        .collect()
}

/// The addresses of a host to probe: host parts, newest first, without repeats.
fn probe_addresses(host: &Host) -> Vec<String> {
    let mut records: Vec<_> = host.addresses.iter().collect();
    records.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
    let mut seen = HashSet::new();
    records.into_iter().filter_map(|a| host_part(&a.address)).filter(|a| seen.insert(a.clone())).take(MAX_ADDRESSES).collect()
}

fn running_key(state: &ProbeState, host: &str) -> String {
    format!("{}|{host}", state.path.display())
}

struct RunningGuard(String);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        if let Some(set) = RUNNING.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
            set.remove(&self.0);
        }
    }
}

/// Reads the greeting on the default ports of the host's addresses, from this core. With `auto`, only when the host was
/// never probed from this core and no probe of it runs. Writes no fact; the finding is a suggestion.
#[allow(clippy::too_many_arguments)]
pub async fn probe_defaults(registry: &Registry, kb: &Kb, state: &ProbeState, core: &str, host_id: &str, protocols: Option<&[String]>, auto: bool, timeouts: Timeouts, aliases: &Aliases) -> Result<Probed, ApiError> {
    let host = host_of(registry, host_id)?;
    crate::registry::host_only(&host).map_err(|why| detail("kb_invalid", why))?;
    let skipped = |at: Option<String>| Probed { host_id: host.id.clone(), core: core.to_string(), auto, skipped: true, probe: "done", probed_at: at, results: Vec::new(), suggestions: Vec::new(), outcome: "skipped" };
    let key = running_key(state, &host.id);
    let _guard = {
        let mut running = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
        let set = running.get_or_insert_with(HashSet::new);
        if auto {
            if let Some(at) = state.probed_at(&host.id) {
                return Ok(skipped(Some(at)));
            }
            if set.contains(&key) {
                let mut s = skipped(None);
                s.probe = "pending";
                return Ok(s);
            }
        }
        set.insert(key.clone());
        RunningGuard(key)
    };
    let results = probe_ports(&probe_addresses(&host), protocols, timeouts, aliases).await?;
    finish_probe(&host, kb, state, core, auto, results)
}

/// How a name of the registry becomes the host `ssh` connects to (job-w646.19): the address records of a host hold the
/// target as it was typed, which can be an alias of the ssh configuration (`Host prod` / `HostName 10.1.2.3`) that
/// no DNS knows. Blocking (it runs `ssh -G`); `None` means the names are used as they are.
pub type Aliases = Option<Arc<dyn Fn(&str) -> Option<String> + Send + Sync>>;

/// The names to connect to for `addresses`: an IP address as it is, any other name as the ssh configuration says
/// (`ssh -G`), as the connect itself would have used it.
async fn connect_names(addresses: &[String], aliases: &Aliases) -> Vec<String> {
    let mut names = Vec::new();
    for address in addresses {
        let looked = match aliases {
            Some(resolve) if address.parse::<std::net::IpAddr>().is_err() => {
                let (resolve, name) = (resolve.clone(), address.clone());
                rt::spawn_blocking(move || resolve(&name)).await.ok().flatten()
            }
            _ => None,
        };
        names.push(looked.and_then(|h| host_part(&h)).unwrap_or_else(|| address.clone()));
    }
    names
}

/// Reads the greeting on the default ports (the ones `protocols` names, else all three) of each address. The result
/// names the address as given; the connection goes to the host the ssh configuration says for it ([`Aliases`]).
pub async fn probe_ports(addresses: &[String], protocols: Option<&[String]>, timeouts: Timeouts, aliases: &Aliases) -> Result<Vec<PortResult>, ApiError> {
    let wanted: Vec<(u16, &str)> = DEFAULT_PORTS.iter().copied().filter(|(_, p)| protocols.is_none_or(|l| l.iter().any(|x| x.trim().eq_ignore_ascii_case(p)))).collect();
    let names = connect_names(addresses, aliases).await;
    let mut tasks = Vec::new();
    for (address, name) in addresses.iter().zip(names) {
        for (port, protocol) in &wanted {
            let (address, name, port, protocol) = (address.clone(), name.clone(), *port, *protocol);
            tasks.push(rt::spawn(async move {
                let target = Target::Tcp { protocol, address: name, port };
                let reply = greet(&target, timeouts).await;
                let status = judge(protocol, &reply);
                PortResult { address, port, protocol: protocol.to_string(), status: status.into(), detail: detail_of(protocol, status, &reply) }
            }));
        }
    }
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.map_err(|_| ApiError::new("unknown"))?);
    }
    Ok(results)
}

/// Turns the findings into suggestions for `host` and records that the host was probed (the person confirms the
/// suggestions; nothing else is written).
fn finish_probe(host: &Host, kb: &Kb, state: &ProbeState, core: &str, auto: bool, results: Vec<PortResult>) -> Result<Probed, ApiError> {
    let now = now_rfc3339();
    let existing = kb.access_entries(&host.id, &host.systems, false);
    let own: Vec<String> = host.addresses.iter().filter_map(|a| host_part(&a.address)).collect();
    let basis = format!("checked from {core} on {}", &now[..10]);
    let suggestions = suggestions_for(&results, &existing, &own, &host.id, &basis);
    state.set_probed(&host.id, &now).map_err(|e| detail("kb_error", format!("the probe could not be recorded: {e}")))?;
    let outcome = outcome_of(&results, &suggestions);
    Ok(Probed { host_id: host.id.clone(), core: core.to_string(), auto, skipped: false, probe: "done", probed_at: Some(now), results, suggestions, outcome })
}

/// The probe of another core's findings for a host of this core's registry (job-w646.15): the other core ran
/// [`probe_ports`] on addresses this core's registry gave the window, and the window brings the results back; this core
/// knows the host's entries, so it makes the suggestions and records that the host was probed. `core` is the label of
/// the core that probed (it goes into the basis of a suggestion). The results are the window's, not an agent's.
pub fn probe_suggestions(registry: &Registry, kb: &Kb, state: &ProbeState, core: &str, host_id: &str, results: Vec<PortResult>) -> Result<Probed, ApiError> {
    let host = host_of(registry, host_id)?;
    crate::registry::host_only(&host).map_err(|why| detail("kb_invalid", why))?;
    let core: String = core.chars().filter(|c| !c.is_control()).take(200).collect();
    if results.len() > MAX_ADDRESSES * DEFAULT_PORTS.len() {
        return Err(detail("kb_invalid", "too many results"));
    }
    // A finding is only a suggestion for what the shown core's registry knows: a protocol and port pair of the probe.
    let known = |r: &PortResult| DEFAULT_PORTS.iter().any(|(p, name)| *p == r.port && *name == r.protocol);
    if results.iter().any(|r| !known(r) || plain_address(&r.address).is_err()) {
        return Err(detail("kb_invalid", "a result is not of a default port"));
    }
    finish_probe(&host, kb, state, &core, false, results)
}

// ---- host_access overlay

/// An entry as `host_access` returns it: the knowledge base's entry and the last check from this core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryView {
    #[serde(flatten)]
    pub entry: AccessEntry,
    pub last_check: Option<LastCheck>,
}

/// The answer of `host_access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostAccessView {
    pub host_id: String,
    pub entries: Vec<EntryView>,
    pub fingerprints: Vec<partnerit_feed::partnerit_systems::Fingerprint>,
    /// `pending`: the host's default ports were never probed from this core; the window starts the probe.
    pub probe: &'static str,
    pub probed_at: Option<String>,
}

/// `host_access` with this core's last checks and the state of the automatic probe.
pub fn view_of(access: crate::access::HostAccess, registry: &Registry, state: &ProbeState) -> HostAccessView {
    let host = registry.host(&access.host_id);
    let file = state.load();
    let entries = access
        .entries
        .into_iter()
        .map(|entry| {
            let target = host.as_ref().and_then(|h| entry_target(&entry, h)).map(|t| t.text());
            let last_check = file.checks.get(&format!("{}/{}/{}", access.host_id, entry.protocol, entry.id)).filter(|c| target.as_deref() == Some(c.target.as_str())).cloned();
            EntryView { entry, last_check }
        })
        .collect();
    let probed_at = file.probed.get(&access.host_id).cloned();
    // The ports of a cluster or an account are never probed, so the window must not start a probe.
    let done = probed_at.is_some() || host.as_ref().is_some_and(|h| !h.is_host());
    HostAccessView { host_id: access.host_id, entries, fingerprints: access.fingerprints, probe: if done { "done" } else { "pending" }, probed_at }
}

// ---- the commands

fn core_of(services: &Services) -> String {
    core_label(services.core())
}

/// `access_check`.
pub async fn access_check(services: &Arc<Services>, host_id: String, protocol: String, id: String) -> Result<Checked, ApiError> {
    let (registry, kb, _) = context(services)?;
    let state = ProbeState::new(services.data_dir());
    let core = core_of(services);
    let r = check_entry(&registry, &kb, &state, &core, &host_id, &protocol, &id, Timeouts::default()).await?;
    if let Some(c) = &r.last_check {
        audit(services, &r.host_id, CHECKED, json!({ "core": core, "protocol": r.protocol, "entry": r.entry, "target": c.target, "status": c.status, "detail": c.detail }));
    }
    Ok(r)
}

/// The ssh configuration of this core as the probe's alias resolver.
fn aliases_of(services: &Arc<Services>) -> Aliases {
    let ssh = services.running()?.ssh.clone();
    Some(Arc::new(move |name| ssh.resolve_hostname(name)))
}

/// `access_probe_defaults`.
pub async fn access_probe_defaults(services: &Arc<Services>, host_id: String, protocols: Option<Vec<String>>, auto: bool) -> Result<Probed, ApiError> {
    let (registry, kb, _) = context(services)?;
    let state = ProbeState::new(services.data_dir());
    let core = core_of(services);
    let r = probe_defaults(&registry, &kb, &state, &core, &host_id, protocols.as_deref(), auto, Timeouts::default(), &aliases_of(services)).await?;
    if !r.skipped {
        let mut addresses: Vec<&str> = r.results.iter().map(|p| p.address.as_str()).collect();
        addresses.dedup();
        let ports: Vec<serde_json::Value> = r.results.iter().map(|p| json!({ "address": p.address, "port": p.port, "status": p.status, "protocol": p.protocol })).collect();
        audit(services, &r.host_id, PROBED, json!({ "core": core, "auto": auto, "addresses": addresses, "ports": ports }));
    }
    Ok(r)
}

/// `access_check_target`: a check of an address from this core, for a host of another core's registry.
#[allow(clippy::too_many_arguments)]
pub async fn access_check_target(services: &Arc<Services>, protocol: String, address: Option<String>, port: Option<i64>, display: Option<i64>, url: Option<String>, via_tunnel: bool, serial_port: Option<String>) -> Result<CheckedTarget, ApiError> {
    services.require_login()?;
    let core = core_of(services);
    let r = check_target(&core, &protocol, address.as_deref(), port, display, url.as_deref(), via_tunnel, serial_port.as_deref(), Timeouts::default()).await?;
    if let Some(c) = &r.last_check {
        audit_without_host(services, CHECKED, json!({ "core": core, "protocol": r.protocol, "entry": null, "target": c.target, "status": c.status, "detail": c.detail }));
    }
    Ok(r)
}

/// The outcome of `access_probe_target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbedTarget {
    pub core: String,
    pub results: Vec<PortResult>,
}

/// `access_probe_target`: the default ports of the given addresses (at most [`MAX_ADDRESSES`]), from this core.
pub async fn access_probe_target(services: &Arc<Services>, addresses: Vec<String>, protocols: Option<Vec<String>>) -> Result<ProbedTarget, ApiError> {
    services.require_login()?;
    let mut list: Vec<String> = Vec::new();
    for a in addresses.iter().take(MAX_ADDRESSES) {
        let a = plain_address(a)?;
        if !list.contains(&a) {
            list.push(a);
        }
    }
    if list.is_empty() {
        return Err(detail("access_probe_no_address", "the host has no address to probe"));
    }
    let core = core_of(services);
    let results = probe_ports(&list, protocols.as_deref(), Timeouts::default(), &aliases_of(services)).await?;
    let ports: Vec<serde_json::Value> = results.iter().map(|p| json!({ "address": p.address, "port": p.port, "status": p.status, "protocol": p.protocol })).collect();
    audit_without_host(services, PROBED, json!({ "core": core, "auto": false, "addresses": list, "ports": ports }));
    Ok(ProbedTarget { core, results })
}

/// `access_probe_suggest`: the suggestions for a host of this core's registry from the results another core found.
pub async fn access_probe_suggest(services: &Arc<Services>, host_id: String, core: String, results: Vec<PortResult>) -> Result<Probed, ApiError> {
    let s = services.clone();
    let state = ProbeState::new(services.data_dir());
    rt::spawn_blocking(move || {
        let (registry, kb, _) = context(&s)?;
        probe_suggestions(&registry, &kb, &state, &core, &host_id, results)
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

/// `host_access`: the entries with this core's last checks and the state of the automatic probe.
pub async fn host_access_command(services: &Arc<Services>, host_id: String, include_retired: bool) -> Result<HostAccessView, ApiError> {
    let s = services.clone();
    let state = ProbeState::new(services.data_dir());
    rt::spawn_blocking(move || {
        let (registry, kb, _) = context(&s)?;
        let access = crate::access::host_access(&registry, &kb, &host_id, include_retired)?;
        Ok(view_of(access, &registry, &state))
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_feed::partnerit_kb::Value;
    use partnerit_feed::partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};
    use tokio::net::TcpListener;

    const SSH_LINE: &[u8] = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n";
    // TPKT length 19, CC TPDU, RDP_NEG_RSP flags 0x01 (extended client data supported), length 8, selected protocol.
    const RDP_NLA: &[u8] = &[0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x01, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00];
    const RDP_TLS: &[u8] = &[0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00];
    const RDP_STANDARD: &[u8] = &[0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
    // RDP_NEG_FAILURE: HYBRID_REQUIRED_BY_SERVER (5).
    const RDP_NLA_REQUIRED: &[u8] = &[0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00];
    // A confirm without negotiation data (an old server): TPKT length 11.
    const RDP_OLD: &[u8] = &[0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00];
    const HTTP_COCKPIT: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: cockpit\r\n\r\n<!DOCTYPE html>\n<html><head>\n  <TITLE>\n   Cockpit  - web01 </TITLE>\n</head><body></body></html>";

    fn fast() -> Timeouts {
        Timeouts { connect: Duration::from_millis(800), read: Duration::from_millis(800) }
    }

    #[tokio::test]
    async fn the_ports_of_a_cluster_are_never_probed() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let state = ProbeState::new(dir.path());
        let seen = partnerit_feed::partnerit_systems::ClusterEvidence::new("https://k8s.example.test:6443", Some("00000000-0000-4000-8000-0000000fa4e1"), None).unwrap();
        let c = registry.create_cluster(&seen, "shop", None).unwrap();
        let e = probe_defaults(&registry, &kb, &state, "test", &c.id, None, true, fast(), &Aliases::default()).await.unwrap_err();
        assert_eq!(e.code, "kb_invalid");
        assert_eq!(probe_suggestions(&registry, &kb, &state, "test", &c.id, vec![]).unwrap_err().code, "kb_invalid");
        let view = view_of(crate::access::host_access(&registry, &kb, &c.id, false).unwrap(), &registry, &state);
        assert_eq!(view.probe, "done", "the window starts no probe");
    }

    #[test]
    fn greeting_parsers_read_recorded_bytes() {
        assert_eq!(parse_ssh(SSH_LINE).as_deref(), Some("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"));
        assert_eq!(parse_ssh(b"Welcome\r\nSSH-1.99-dropbear_2022.83\r\n").as_deref(), Some("SSH-1.99-dropbear_2022.83"));
        assert_eq!(parse_ssh(b"HTTP/1.1 400 Bad Request\r\n"), None);
        assert_eq!(parse_ssh(b"SSH-x.y-nope\n"), None);
        assert_eq!(parse_ssh(b""), None);

        assert_eq!(parse_rfb(b"RFB 003.008\n").as_deref(), Some("RFB 3.8"));
        assert_eq!(parse_rfb(b"RFB 003.889\n").as_deref(), Some("RFB 3.889"));
        assert_eq!(parse_rfb(b"RFB 003.00"), None);
        assert_eq!(parse_rfb(b"SSH-2.0-OpenS"), None);

        assert_eq!(parse_rdp_confirm(RDP_NLA), Some(RdpSecurity::Nla));
        assert_eq!(parse_rdp_confirm(RDP_TLS), Some(RdpSecurity::Tls));
        assert_eq!(parse_rdp_confirm(RDP_STANDARD), Some(RdpSecurity::Standard));
        assert_eq!(parse_rdp_confirm(RDP_NLA_REQUIRED), Some(RdpSecurity::Failure(5)));
        assert_eq!(parse_rdp_confirm(RDP_OLD), Some(RdpSecurity::Standard));
        assert_eq!(parse_rdp_confirm(SSH_LINE), None);
        assert_eq!(parse_rdp_confirm(&[0x03, 0x00]), None);
        assert_eq!(RdpSecurity::Nla.text(), "RDP, NLA (CredSSP)");
        assert_eq!(RdpSecurity::Failure(5).text(), "RDP, the server requires NLA");

        assert_eq!(parse_http(HTTP_COCKPIT), Some((200, Some("Cockpit - web01".to_string()))));
        assert_eq!(parse_http(b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n"), Some((302, None)));
        assert_eq!(parse_http(b"HTTP/2 401\r\n\r\n<title></title>"), Some((401, None)));
        assert_eq!(parse_http(b"SSH-2.0-OpenSSH_9.2\r\n"), None);
        assert_eq!(parse_http(b"HTTP/1.1 999 Odd\r\n\r\n"), None);
    }

    #[test]
    fn a_telnet_server_is_told_by_its_options_or_its_question() {
        assert_eq!(parse_telnet(b"\xff\xfd\x18").as_deref(), Some(""), "a server that waits for an answer first");
        assert_eq!(parse_telnet(b"\r\nsw-fake>").as_deref(), Some("sw-fake>"));
        for other in [&b""[..], SSH_LINE, b"220 mail.example.test ESMTP\r\n", b"HTTP/1.1 400 Bad Request\r\n\r\n", b"RFB 003.008\n"] {
            assert_eq!(parse_telnet(other), None, "{other:?}");
        }
    }

    #[test]
    fn web_urls_are_parsed_without_user_information_or_query() {
        let u = WebUrl::parse("https://web01.example.test:4443/admin").unwrap();
        assert_eq!((u.tls, u.host.as_str(), u.port, u.path.as_str()), (true, "web01.example.test", 4443, "/admin"));
        let u = WebUrl::parse("http://web01.example.test").unwrap();
        assert_eq!((u.tls, u.port, u.path.as_str()), (false, 80, "/"));
        let u = WebUrl::parse("https://[fd00::5]:8006/").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.text().as_str(), u.host_header().as_str()), ("fd00::5", 8006, "https://[fd00::5]:8006/", "[fd00::5]:8006"));
        assert!(WebUrl::parse("ftp://host/").is_none());
        assert!(WebUrl::parse("https://user@host/").is_none());
        assert!(WebUrl::parse("https://host/a?b=1").is_none());
        assert!(WebUrl::parse("https://host:0/").is_none());
    }

    #[test]
    fn timestamps_are_utc_rfc3339() {
        let t = now_rfc3339();
        assert_eq!(t.len(), 20, "{t}");
        assert!(t.starts_with("20") && t.ends_with('Z') && &t[10..11] == "T", "{t}");
    }

    /// A listener that sends `first` (if any) on connect, or, after reading something, `answer`. Returns its port.
    async fn serve(first: Option<&'static [u8]>, answer: Option<&'static [u8]>) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Some(b) = first {
                        let _ = s.write_all(b).await;
                    }
                    if let Some(b) = answer {
                        let mut buf = [0u8; 1024];
                        if s.read(&mut buf).await.unwrap_or(0) > 0 {
                            let _ = s.write_all(b).await;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                });
            }
        });
        port
    }

    fn tcp(protocol: &'static str, port: u16) -> Target {
        Target::Tcp { protocol, address: "127.0.0.1".into(), port }
    }

    #[test]
    fn readers_read_greetings_from_a_local_listener() {
        rt::block_on(async {
            let ssh = serve(Some(SSH_LINE), None).await;
            assert!(matches!(greet(&tcp("ssh", ssh), fast()).await, Reply::Ssh { banner } if banner.starts_with("SSH-2.0-OpenSSH")));
            let rfb = serve(Some(b"RFB 003.008\n"), None).await;
            assert_eq!(greet(&tcp("vnc", rfb), fast()).await, Reply::Rfb { version: "RFB 3.8".into() });
            let rdp = serve(None, Some(RDP_NLA)).await;
            assert_eq!(greet(&tcp("rdp", rdp), fast()).await, Reply::Rdp { security: RdpSecurity::Nla });
            let http = serve(None, Some(HTTP_COCKPIT)).await;
            let url = WebUrl::parse(&format!("http://127.0.0.1:{http}/")).unwrap();
            let r = greet(&Target::Web(url.clone(), url.text()), fast()).await;
            assert_eq!(r, Reply::Http { status: 200, title: Some("Cockpit - web01".into()), certificate: None });
            assert_eq!(judge("web", &r), "answers");
            // An HTTP server on an SSH port is something else; a silent port has no greeting.
            let http_as_ssh = serve(Some(b"HTTP/1.1 400 Bad Request\r\n\r\n"), None).await;
            let r = greet(&tcp("ssh", http_as_ssh), fast()).await;
            assert_eq!(judge("ssh", &r), "other");
            assert!(detail_of("ssh", "other", &r).contains("not ssh"), "{r:?}");
            let silent = serve(None, None).await;
            let r = greet(&tcp("vnc", silent), fast()).await;
            assert_eq!(r, Reply::Other { note: "connected, no vnc greeting".into() });
            // A closed port.
            let closed = {
                let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
                l.local_addr().unwrap().port()
            };
            // Windows asks a closed port again and says that it is refused after 2 s: the check's own limits.
            let r = greet(&tcp("ssh", closed), Timeouts::default()).await;
            assert_eq!(judge("ssh", &r), "no_answer");
            assert_eq!(detail_of("ssh", "no_answer", &r), "no answer: connection refused");
        });
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
        state: ProbeState,
    }

    fn fixture(address: &str) -> (Fixture, Host) {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", "SHA256:fakeFingerprint1").unwrap();
        let host = match registry.observe(&Evidence::new(address, 22, Some("web01"), vec![fp])).unwrap() {
            Observation::New { host } => host,
            other => panic!("expected a new host, got {other:?}"),
        };
        let state = ProbeState::new(dir.path());
        (Fixture { _dir: dir, registry, kb, state }, host)
    }

    fn set_entry(f: &Fixture, host: &Host, protocol: &str, id: &str, fields: &[(&str, Value)], url: Option<&str>) {
        let mut fields: Vec<(String, Value)> = fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        if let Some(u) = url {
            fields.push(("url".into(), Value::Text(u.into())));
        }
        for (name, value) in fields {
            let key = partnerit_feed::partnerit_kb::AccessKey::key(protocol, id, &name);
            f.kb.add_person_fact(&host.id, &partnerit_feed::partnerit_kb::PersonFactInput { key, value, basis: "test".into(), label: "alice.example".into() }).unwrap();
        }
    }

    fn fact_count(f: &Fixture, host: &Host) -> usize {
        f.kb.agent_facts(&host.id, &[]).len()
    }

    #[test]
    fn access_check_stores_the_result_and_changes_no_fact() {
        rt::block_on(async {
            let ssh = serve(Some(SSH_LINE), None).await;
            let http = serve(None, Some(HTTP_COCKPIT)).await;
            let (f, host) = fixture("127.0.0.1");
            set_entry(&f, &host, "ssh", "2222", &[("port", Value::Int(i64::from(ssh)))], None);
            set_entry(&f, &host, "rdp", "3390", &[("port", Value::Int(i64::from(ssh)))], None);
            set_entry(&f, &host, "web", "cockpit", &[], Some(&format!("http://127.0.0.1:{http}/")));
            set_entry(&f, &host, "vnc", "5901", &[("display", Value::Int(1)), ("via", Value::Text("ops@127.0.0.1:22".into()))], None);
            set_entry(&f, &host, "web", "inner", &[("via", Value::Text("ops@127.0.0.1:22".into()))], Some(&format!("http://127.0.0.1:{http}/")));
            let before = fact_count(&f, &host);
            let entries_before = f.kb.access_entries(&host.id, &host.systems, true);

            let core = "alice@jump-example (core-aaaa)";
            let r = check_entry(&f.registry, &f.kb, &f.state, core, &host.id, "ssh", "2222", fast()).await.unwrap();
            let c = r.last_check.clone().unwrap();
            assert_eq!((c.status.as_str(), c.core.as_str(), c.target.as_str()), ("answers", core, format!("127.0.0.1:{ssh}").as_str()));
            assert!(c.detail.starts_with("SSH-2.0-OpenSSH_9.2p1"), "{c:?}");

            // An RDP entry on an SSH port: something answers, not as RDP.
            let r = check_entry(&f.registry, &f.kb, &f.state, core, &host.id, "rdp", "3390", fast()).await.unwrap();
            assert_eq!(r.last_check.as_ref().unwrap().status, "other");

            let r = check_entry(&f.registry, &f.kb, &f.state, core, &host.id, "web", "cockpit", fast()).await.unwrap();
            let c = r.last_check.unwrap();
            assert_eq!((c.status.as_str(), c.detail.as_str()), ("answers", "HTTP 200, title: Cockpit - web01"));

            // A tunnelled VNC entry is not checked from here.
            let r = check_entry(&f.registry, &f.kb, &f.state, core, &host.id, "vnc", "5901", fast()).await.unwrap();
            assert!(!r.checked && r.last_check.is_none());
            assert!(f.state.last_check(&host.id, "vnc", "5901", None).is_none());
            // Nor a page behind a tunnel, although something answers at its address here.
            let r = check_entry(&f.registry, &f.kb, &f.state, core, &host.id, "web", "inner", fast()).await.unwrap();
            assert_eq!((r.checked, r.target.is_none(), r.last_check.is_none()), (false, true, true));

            assert_eq!(check_entry(&f.registry, &f.kb, &f.state, core, &host.id, "ssh", "nope", fast()).await.unwrap_err().code, "kb_access_unknown_entry");
            assert_eq!(check_entry(&f.registry, &f.kb, &f.state, "x", "nope", "ssh", "2222", fast()).await.unwrap_err().code, "kb_unknown_host");

            // Stored per core in the state, shown with the entry while its target is unchanged, and no fact changed.
            let access = crate::access::host_access(&f.registry, &f.kb, &host.id, false).unwrap();
            assert_eq!(access.entries.len(), 5);
            let view = view_of(access, &f.registry, &f.state);
            let by = |id: &str| view.entries.iter().find(|e| e.entry.id == id).unwrap();
            assert_eq!(by("2222").last_check.as_ref().unwrap().status, "answers");
            assert_eq!(by("cockpit").last_check.as_ref().unwrap().status, "answers");
            assert!(by("5901").last_check.is_none());
            assert_eq!(view.probe, "pending");
            assert_eq!(fact_count(&f, &host), before);
            assert_eq!(f.kb.access_entries(&host.id, &host.systems, true), entries_before);

            // A changed port makes the old result stale: it is not shown for the new target.
            set_entry(&f, &host, "ssh", "2222", &[("port", Value::Int(i64::from(ssh) + 1))], None);
            let view = view_of(crate::access::host_access(&f.registry, &f.kb, &host.id, false).unwrap(), &f.registry, &f.state);
            assert!(view.entries.iter().find(|e| e.entry.id == "2222").unwrap().last_check.is_none());

            // A closed port is a failed check, stored with the reason.
            let closed = {
                let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
                l.local_addr().unwrap().port()
            };
            set_entry(&f, &host, "ssh", "2299", &[("port", Value::Int(i64::from(closed)))], None);
            let r = check_entry(&f.registry, &f.kb, &f.state, core, &host.id, "ssh", "2299", Timeouts::default()).await.unwrap();
            let c = r.last_check.unwrap();
            assert_eq!((c.status.as_str(), c.detail.as_str()), ("no_answer", "no answer: connection refused"));
        });
    }

    #[test]
    fn default_port_probe_runs_once_and_suggests_without_writing() {
        rt::block_on(async {
            // 22, 3389 and 5900 on the loopback are not ours to use in a test: the probe's ports are the constants, so
            // this test checks the pieces around them: the suggestion rules and the once-per-core state.
            let (f, host) = fixture("127.0.0.1");
            let before = fact_count(&f, &host);
            let core = "alice@jump-example (core-aaaa)";
            assert_eq!(f.state.probed_at(&host.id), None);
            let p = probe_defaults(&f.registry, &f.kb, &f.state, core, &host.id, Some(&["ssh".to_string()]), true, fast(), &None).await.unwrap();
            assert!(!p.skipped && p.probe == "done" && p.probed_at.is_some());
            assert_eq!(p.results.len(), 1, "one address, one wanted protocol: {p:?}");
            assert_eq!((p.results[0].port, p.results[0].protocol.as_str()), (22, "ssh"));
            assert_eq!(fact_count(&f, &host), before, "a probe writes no fact");
            // Automatic runs once per (host, core): the second one makes no connection.
            let again = probe_defaults(&f.registry, &f.kb, &f.state, core, &host.id, None, true, fast(), &None).await.unwrap();
            assert!(again.skipped && again.results.is_empty() && again.probed_at == p.probed_at, "{again:?}");
            // A request by the person probes again.
            let manual = probe_defaults(&f.registry, &f.kb, &f.state, core, &host.id, Some(&["vnc".to_string()]), false, fast(), &None).await.unwrap();
            assert!(!manual.skipped && manual.results.len() == 1 && manual.results[0].port == 5900);
            // The state names the host as probed in `host_access`.
            let view = view_of(crate::access::host_access(&f.registry, &f.kb, &host.id, false).unwrap(), &f.registry, &f.state);
            assert_eq!(view.probe, "done");
            assert_eq!(probe_defaults(&f.registry, &f.kb, &f.state, core, "nope", None, true, fast(), &None).await.unwrap_err().code, "kb_unknown_host");
        });
    }

    #[test]
    fn a_probe_says_what_it_came_to_and_not_only_that_nothing_was_suggested() {
        let r = |status: &str, detail: &str| PortResult { address: "h".into(), port: 22, protocol: "ssh".into(), status: status.into(), detail: detail.into() };
        let sug = Suggestion { protocol: "ssh".into(), address: "h".into(), port: 22, id: "22".into(), detail: "SSH-2.0-x".into(), set: json!({}) };
        assert_eq!(outcome_of(&[r("answers", "SSH-2.0-x")], &[sug]), "found");
        // The host answers and has an entry for the port: nothing new, but something answered.
        assert_eq!(outcome_of(&[r("answers", "SSH-2.0-x"), r("no_answer", "no answer: connection refused")], &[]), "known_only");
        assert_eq!(outcome_of(&[r("no_answer", "no answer: connection refused"), r("other", "connected, no ssh greeting")], &[]), "nothing_answered");
        assert_eq!(outcome_of(&[r("no_answer", &format!("no answer: {NOT_RESOLVED}"))], &[]), "unresolved");
        assert_eq!(outcome_of(&[r("no_answer", &format!("no answer: {NOT_RESOLVED}")), r("no_answer", "no answer: timed out")], &[]), "nothing_answered");
        assert_eq!(outcome_of(&[], &[]), "no_address");
    }

    #[test]
    fn a_name_that_does_not_resolve_is_told_apart_and_an_ssh_alias_is_resolved_like_ssh_does() {
        rt::block_on(async {
            let ssh = ["ssh".to_string()];
            // `.invalid` never resolves (RFC 6761): the reason says so and does not say "refused".
            let none: Aliases = None;
            let r = probe_ports(&["prod-alias.invalid".to_string()], Some(&ssh), fast(), &none).await.unwrap();
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].status, "no_answer");
            assert!(r[0].detail.ends_with(NOT_RESOLVED), "{:?}", r[0]);
            // With the ssh configuration's HostName the connection goes there, and the result keeps the recorded name
            // (the host's entries and the suggestions refer to it).
            let seen = Arc::new(Mutex::new(Vec::<String>::new()));
            let log = seen.clone();
            let aliases: Aliases = Some(Arc::new(move |name: &str| {
                log.lock().unwrap().push(name.to_string());
                (name == "prod-alias.invalid").then(|| "127.0.0.1".to_string())
            }));
            let r = probe_ports(&["prod-alias.invalid".to_string(), "10.0.0.9".to_string()], Some(&ssh), fast(), &aliases).await.unwrap();
            assert_eq!(r[0].address, "prod-alias.invalid");
            assert!(!r[0].detail.ends_with(NOT_RESOLVED), "the alias was not resolved: {:?}", r[0]);
            // An IP address is not looked up in the ssh configuration.
            assert_eq!(*seen.lock().unwrap(), vec!["prod-alias.invalid".to_string()]);
        });
    }

    #[test]
    fn probe_suggestions_leave_out_what_the_host_already_has() {
        let (f, host) = fixture("127.0.0.1");
        set_entry(&f, &host, "ssh", "22", &[("port", Value::Int(22))], None);
        let existing = f.kb.access_entries(&host.id, &host.systems, false);
        let r = |address: &str, port: u16, protocol: &str, status: &str| PortResult { address: address.into(), port, protocol: protocol.into(), status: status.into(), detail: "d".into() };
        let results = [r("127.0.0.1", 22, "ssh", "answers"), r("127.0.0.1", 3389, "rdp", "answers"), r("127.0.0.1", 5900, "vnc", "no_answer"), r("10.0.5.7", 22, "ssh", "answers")];
        let own = ["127.0.0.1".to_string()];
        let s = suggestions_for(&results, &existing, &own, &host.id, "checked from c on 2026-12-15");
        // 22 is known (an entry without an address stands for every address of the host); 3389 answers and is new;
        // 5900 did not answer.
        let found: Vec<(&str, &str, u16, &str)> = s.iter().map(|x| (x.protocol.as_str(), x.address.as_str(), x.port, x.id.as_str())).collect();
        assert_eq!(found, [("rdp", "127.0.0.1", 3389, "3389")]);
        assert_eq!(s[0].set, json!({"hostId": host.id, "protocol": "rdp", "id": "3389", "address": "127.0.0.1", "port": 3389, "basis": "checked from c on 2026-12-15"}));
        // A retired entry does not count.
        crate::access::retire(&f.registry, &f.kb, "alice.example", &host.id, "ssh", "22").unwrap();
        let existing = f.kb.access_entries(&host.id, &host.systems, false);
        assert_eq!(suggestions_for(&results, &existing, &own, &host.id, "b").len(), 3);
    }

    /// Job-w646.15: a check or a probe through another core carries the address, never the host id.
    #[test]
    fn a_check_through_another_core_names_the_address_and_needs_no_host() {
        rt::block_on(async {
            let ssh = serve(Some(SSH_LINE), None).await;
            let http = serve(None, Some(HTTP_COCKPIT)).await;
            let core = "bob@other-example (core-bbbb)";
            let r = check_target(core, "ssh", Some("127.0.0.1"), Some(i64::from(ssh)), None, None, false, None, fast()).await.unwrap();
            let c = r.last_check.clone().unwrap();
            assert!(r.checked && c.status == "answers" && c.core == core && c.target == format!("127.0.0.1:{ssh}"), "{r:?}");
            let telnet = serve(Some(b"\xff\xfb\x01\xff\xfb\x03\r\nUser Access Verification\r\n\r\nUsername: "), None).await;
            let r = check_target(core, "telnet", Some("127.0.0.1"), Some(i64::from(telnet)), None, None, false, None, fast()).await.unwrap().last_check.unwrap();
            assert_eq!((r.status.as_str(), r.detail.as_str()), ("answers", "Telnet: User Access Verification Username:"));
            let r = check_target(core, "telnet", Some("127.0.0.1"), Some(i64::from(ssh)), None, None, false, None, fast()).await.unwrap().last_check.unwrap();
            assert_eq!(r.status, "other", "an SSH server: {}", r.detail);
            let r = check_target(core, "serial", None, None, None, None, false, Some("/dev/serial/by-id/usb-Fake_none-if00"), fast()).await.unwrap().last_check.unwrap();
            assert_eq!((r.status.as_str(), r.target.as_str()), ("no_answer", "/dev/serial/by-id/usb-Fake_none-if00"));
            assert_eq!(check_target(core, "serial", None, None, None, None, false, None, fast()).await.unwrap_err().code, "access_check_no_target");
            let r = check_target(core, "web", None, None, None, Some(&format!("http://127.0.0.1:{http}/")), false, None, fast()).await.unwrap();
            assert_eq!(r.last_check.unwrap().detail, "HTTP 200, title: Cockpit - web01");
            // An RDP check of an SSH port: something answers, not as RDP.
            let r = check_target(core, "rdp", Some("127.0.0.1"), Some(i64::from(ssh)), None, None, false, None, fast()).await.unwrap();
            assert_eq!(r.last_check.unwrap().status, "other");
            // A tunnelled VNC entry is not checked from here; the display gives the port otherwise.
            let r = check_target(core, "vnc", Some("127.0.0.1"), None, Some(1), None, true, None, fast()).await.unwrap();
            assert!(!r.checked && r.last_check.is_none());
            let r = check_target(core, "vnc", Some("127.0.0.1"), None, Some(1), None, false, None, fast()).await.unwrap();
            assert_eq!(r.target.as_deref(), Some("127.0.0.1:5901"));
            assert_eq!(check_target(core, "ssh", None, None, None, None, false, None, fast()).await.unwrap_err().code, "access_check_no_target");
            assert_eq!(check_target(core, "tftp", Some("127.0.0.1"), None, None, None, false, None, fast()).await.unwrap_err().code, "access_check_unsupported");
            for bad in ["", "ssh://host", "a b", "host/path", "host?x=1"] {
                assert_eq!(check_target(core, "ssh", Some(bad), None, None, None, false, None, fast()).await.unwrap_err().code, "kb_invalid", "{bad:?}");
            }
            // The default ports of given addresses (a closed loopback port answers nothing).
            let results = probe_ports(&["127.0.0.1".to_string()], Some(&["ssh".to_string()]), fast(), &None).await.unwrap();
            assert_eq!(results.len(), 1);
            assert_eq!((results[0].port, results[0].protocol.as_str()), (22, "ssh"));
        });
    }

    #[test]
    fn another_cores_findings_become_suggestions_for_the_host_of_this_registry() {
        let (f, host) = fixture("127.0.0.1");
        let core = "bob@other-example (core-bbbb)";
        let r = |address: &str, port: u16, protocol: &str, status: &str| PortResult { address: address.into(), port, protocol: protocol.into(), status: status.into(), detail: "d".into() };
        let before = fact_count(&f, &host);
        let p = probe_suggestions(&f.registry, &f.kb, &f.state, core, &host.id, vec![r("127.0.0.1", 22, "ssh", "answers"), r("127.0.0.1", 5900, "vnc", "no_answer")]).unwrap();
        assert_eq!((p.core.as_str(), p.skipped, p.probe), (core, false, "done"));
        assert_eq!(p.suggestions.len(), 1);
        assert!(p.suggestions[0].set["basis"].as_str().unwrap().starts_with(&format!("checked from {core} on ")), "{:?}", p.suggestions[0].set);
        assert_eq!(fact_count(&f, &host), before, "nothing is written until the person confirms");
        assert!(f.state.probed_at(&host.id).is_some(), "the host counts as probed");
        // What is not a default-port result is refused, and so is an unknown host.
        assert_eq!(probe_suggestions(&f.registry, &f.kb, &f.state, core, &host.id, vec![r("127.0.0.1", 2222, "ssh", "answers")]).unwrap_err().code, "kb_invalid");
        assert_eq!(probe_suggestions(&f.registry, &f.kb, &f.state, core, &host.id, vec![r("not a host", 22, "ssh", "answers")]).unwrap_err().code, "kb_invalid");
        assert_eq!(probe_suggestions(&f.registry, &f.kb, &f.state, core, "nope", vec![]).unwrap_err().code, "kb_unknown_host");
    }

    #[test]
    fn address_of_an_entry_falls_back_to_the_hosts_last_address() {
        let (f, host) = fixture("web01.example.test");
        set_entry(&f, &host, "ssh", "2222", &[("port", Value::Int(2222))], None);
        let entry = f.kb.access_entries(&host.id, &host.systems, false).remove(0);
        assert_eq!(address_of(&entry, &host).as_deref(), Some("web01.example.test"));
        let t = target_of(&entry, &host, "").unwrap().unwrap();
        assert_eq!(t.text(), "web01.example.test:2222");
    }
}
