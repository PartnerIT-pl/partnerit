//! The window's list of cores (plan, "Remote cores and the jumphost", "Several cores").
//!
//! - **The local core** is not stored: at every start the window looks for it by itself (`CoreLink::detect_local`: the
//!   program installed with the window, or a core that already runs in the window's places) and puts it on the list
//!   with the id [`LOCAL`]. It cannot be removed: it is found again at the next start.
//! - **Registered cores** are kept in `cores.json` in the window's configuration directory: each has a name and what its
//!   link needs ([`Address`]): over WSS the jumphost, the port, the core's account and the authority (DER) the window
//!   pinned when it paired; over SSH the destination and its `ssh_config` options; over RDP the Windows computer's host,
//!   its RDP port and the Windows account. The window stores no password,
//!   token or pairing code; the pinned authority is a public certificate. The core's instance, host and account as it
//!   reported them at pairing, and its device on the server once its login status names one, are kept too.
//! - **Registering** a WSS core pairs with it with the code the person typed (`partnerit_link::wss::pair` with the
//!   server name `<account>.<jumphost>`) and pins its authority; registering the same jumphost, port and account again
//!   pairs again and replaces the pinned authority (what the person does after `untrusted_certificate`). An SSH core is
//!   stored as typed; its first link pairs over the SSH login (`ssh_link.rs`). An RDP core is stored as typed too; its
//!   first link pairs inside the RDP connection (`rdp_link.rs`).
//! - **Removing** a core first revokes the window's key on it over the link (`core_window_unpair`, `PROTOCOL.md`
//!   section 5.1), then deletes the entry and the window's copy of that core's refresh token. When the core cannot be
//!   reached, the removal is refused with the reason, unless the person forces it: the key then stays accepted on
//!   that core until someone runs `partnerit-core windows revoke` there.
//! - **Links.** The window holds a link to every core it uses, all open at once (`links.rs`): the local core, the
//!   active core and every core set to connect at start (`connect_at_start`, chosen when the core is registered). A
//!   core the person makes active is linked then; the cores linked before stay linked.
//! - **The active core** is the one whose workspace the page shows and the target of a command that names no core:
//!   chosen by the person (`core_activate`, kept in the file), else the local core, else the first registered one.
//!   With no core at all the page shows the registration (`Screen::CoreSetup`).
//! - **Each row** of the list says the state of its core's link (`link`, the form of `LinkState`; absent while the
//!   window holds no link to it) and, in the server mode, its login (`login`: `signed_in` with the account's name and
//!   the core a delegation came `through`, `signed_out`, or `needs_login` when no linked core could sign it in) and
//!   the state of its single sign-on by delegation (`delegation`: `signing_in`, `signed_in` or `failed`, with the core
//!   it goes `through` and the `code` of a failure; absent while none was tried). This is the one place the page reads
//!   it from, for the active core as for any other.
//!
//! Commands of the page: `cores_list`, `cores_detect`, `core_register_wss`, `core_register_ssh`, `core_register_rdp`,
//! `core_set_forwarding`, `core_set_connect_at_start`,
//! `core_unregister`, `core_activate`, `core_link_retry`, `window_key`; the event `cores-changed` carries the same view as `cores_list` whenever it
//! changes.

use crate::app_state::{ApiErrorOut, Controller, Delegation};
use crate::core_link::{Endpoint, LinkState, LocalCore, PageError};
use base64::Engine as _;
use partnerit_link::pairing::PAIRING_TIME_LIMIT;
use partnerit_link::process::X11Mode;
use partnerit_link::wss::{self, Target};
use partnerit_link::{HandshakeError, Options, PairingCode, Questions, Welcomed, WindowEnd, WindowHello, WINDOW_TIME_LIMIT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::State;
use tokio::net::TcpStream;

/// The id of the local core on the list.
pub const LOCAL: &str = "local";
/// The file of the registered cores in the window's configuration directory.
const FILE_NAME: &str = "cores.json";
/// The core's command by which the window revokes its own key (`partnerit-core/src/requests.rs`).
pub const UNPAIR: &str = "core_window_unpair";
const NAME_LIMIT: usize = 64;

/// How a WSS link reaches the jumphost's front: a TCP connection to the target's host and port. The tests hand the
/// connection to an in-process core instead.
pub type Dialer = Arc<dyn Fn(Target) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>> + Send + Sync>;

/// The dialer of the window: TCP to the jumphost.
pub fn tcp_dialer() -> Dialer {
    Arc::new(|t: Target| {
        Box::pin(async move {
            let s = TcpStream::connect((t.host.as_str(), t.port)).await?;
            let _ = s.set_nodelay(true);
            Ok(s)
        })
    })
}

async fn dial(dialer: &Dialer, target: &Target) -> Result<TcpStream, HandshakeError> {
    match tokio::time::timeout(WINDOW_TIME_LIMIT, dialer(target.clone())).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(HandshakeError::Io(e)),
        Err(_) => Err(HandshakeError::Timeout),
    }
}

/// Links a paired WSS core, trusting only the pinned `authority`.
pub async fn link_wss(dialer: &Dialer, target: &Target, authority: &[u8], hello: &WindowHello<'_>) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let stream = dial(dialer, target).await?;
    wss::connect_over(stream, target, authority, hello, WINDOW_TIME_LIMIT, Options::default()).await
}

/// What a pairing gave: the authority to pin and the core as it named itself.
#[derive(Debug, Clone)]
pub struct Paired {
    pub authority: Vec<u8>,
    pub instance: String,
    pub host: String,
    pub account: String,
}

/// Pairs with a WSS core with the typed `code` and ends that link (the core is linked again when it becomes active).
pub async fn pair_wss(dialer: &Dialer, target: &Target, code: &PairingCode, hello: &WindowHello<'_>) -> Result<Paired, HandshakeError> {
    let stream = dial(dialer, target).await?;
    let (welcomed, end, _questions) = wss::pair_over(stream, target, code, hello, PAIRING_TIME_LIMIT, Options::default()).await?;
    end.close();
    // A core that accepted the key without a pairing (already paired) sends no authority: nothing can be pinned.
    let authority = welcomed.authority.ok_or(HandshakeError::UntrustedCertificate)?;
    Ok(Paired { authority, instance: welcomed.core.instance, host: welcomed.core.host, account: welcomed.core.account })
}

/// Revokes the window's key on the core of `end` (`core_window_unpair`) and ends the link: whether the key was
/// still accepted.
pub async fn unpair(end: &WindowEnd) -> Result<bool, PageError> {
    let null = serde_json::value::RawValue::from_string("null".into()).expect("valid");
    let answer = end.call(UNPAIR, &null).await;
    end.close();
    let raw = answer?;
    let v: Value = serde_json::from_str(raw.get()).map_err(|_| PageError::new("parse_error"))?;
    Ok(v["revoked"].as_bool().unwrap_or(false))
}

/// The page's error of a link that did not open.
pub fn handshake_error(e: &HandshakeError) -> PageError {
    PageError { code: e.code().to_string(), data: json!({ "detail": e.to_string() }) }
}

// ---- the stored list

/// How a registered core is reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum Address {
    Wss {
        host: String,
        port: u16,
        account: String,
        #[serde(default)]
        behind_proxy: bool,
        /// The pinned authority's certificate (DER) in standard base64.
        authority: String,
    },
    Ssh {
        destination: String,
        /// `ssh_config` options, each `Key=Value`.
        #[serde(default)]
        options: Vec<String>,
        /// X11 forwarding for the person's terminals on this core: off unless the entry says so.
        #[serde(default)]
        forward_x11: bool,
        /// With `forward_x11`: trusted forwarding (`-Y`, remote programs can read the person's keyboard and screen)
        /// instead of the untrusted default. Meaningless, and always false, while `forward_x11` is off.
        #[serde(default)]
        x11_trusted: bool,
        #[serde(default)]
        forward_agent: bool,
    },
    /// A core on a Windows computer, in the session of `account` (`user` or `DOMAIN\user`) reached over RDP.
    Rdp {
        host: String,
        port: u16,
        account: String,
    },
}

/// One registered core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    #[serde(flatten)]
    pub address: Address,
    /// The core's instance, host and account as it reported them when the window paired.
    #[serde(default)]
    pub instance: Option<String>,
    #[serde(default)]
    pub core_host: Option<String>,
    #[serde(default)]
    pub core_account: Option<String>,
    /// The core's device on the server as versions up to v0.2.11 recorded it from the core's login status. Only read, to
    /// find the core a token copy of that time belongs to (`token_copy.rs`); nothing writes it any more, because the
    /// core chooses what its status names.
    #[serde(default)]
    pub device_id: Option<String>,
    /// The window links the core at its start, not only when the person makes it active.
    #[serde(default)]
    pub connect_at_start: bool,
    /// The person's switch for the local-browser mode of this core (`core_set_web_local`): its web sessions run their
    /// browser on this computer unless the agent asks for `core`. The window tells the core on every link.
    #[serde(default)]
    pub web_local: bool,
}

impl Entry {
    /// The core the link goes to.
    pub fn endpoint(&self) -> Option<Endpoint> {
        match &self.address {
            Address::Wss { host, port, account, behind_proxy, authority } => {
                let authority = base64::engine::general_purpose::STANDARD.decode(authority).ok()?;
                Some(Endpoint::Wss { target: Target { host: host.clone(), port: *port, account: account.clone(), behind_proxy: *behind_proxy }, authority })
            }
            Address::Ssh { destination, options, forward_x11, x11_trusted, forward_agent } => Some(Endpoint::Ssh {
                destination: destination.clone(),
                options: options.clone(),
                forward_agent: *forward_agent,
                x11: match (*forward_x11, *x11_trusted) {
                    (false, _) => X11Mode::Off,
                    (true, false) => X11Mode::Untrusted,
                    (true, true) => X11Mode::Trusted,
                },
            }),
            Address::Rdp { host, port, account } => Some(Endpoint::Rdp { target: crate::rdp_link::RdpTarget { host: host.clone(), port: *port, account: account.clone() } }),
        }
    }
}

/// The file `cores.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoresFile {
    /// The core the person chose; the local core when it is [`LOCAL`].
    #[serde(default)]
    pub active: Option<String>,
    #[serde(default)]
    pub cores: Vec<Entry>,
}

pub fn load(dir: &Path) -> CoresFile {
    std::fs::read_to_string(dir.join(FILE_NAME)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Writes the file through a temporary file and a rename, so a crash never leaves half a file.
pub fn save(dir: &Path, file: &CoresFile) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let temp = dir.join(format!("{FILE_NAME}.tmp"));
    std::fs::write(&temp, serde_json::to_vec_pretty(file).map_err(io::Error::other)?)?;
    std::fs::rename(&temp, dir.join(FILE_NAME))
}

/// The core to link: the chosen one while it is on the list, else the local core, else the first registered one.
pub fn choose_active(file: &CoresFile, local: bool) -> Option<String> {
    let listed = |id: &str| if id == LOCAL { local } else { file.cores.iter().any(|c| c.id == id) };
    match file.active.as_deref() {
        Some(id) if listed(id) => Some(id.to_string()),
        _ if local => Some(LOCAL.to_string()),
        _ => file.cores.first().map(|c| c.id.clone()),
    }
}

// ---- validation of what the person typed

fn invalid(code: &str) -> PageError {
    PageError::new(code)
}

fn clean_name(name: Option<&str>, default: String) -> Result<String, PageError> {
    let name = name.map(str::trim).filter(|n| !n.is_empty()).map(str::to_string).unwrap_or(default);
    if name.chars().count() > NAME_LIMIT || name.chars().any(char::is_control) {
        return Err(invalid("core_name_invalid"));
    }
    Ok(name)
}

/// A DNS name or an IPv4 address: the server name `<account>.<host>` must be a DNS name the front can read.
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// An account name as the front reads it from the first label of the server name.
fn valid_account(account: &str) -> bool {
    let mut chars = account.chars();
    account.len() <= 32
        && chars.next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// `[user@]host`, as `ssh` takes it: never an option (no leading `-`), no spaces or control characters.
fn valid_destination(d: &str) -> bool {
    !d.is_empty() && d.len() <= 255 && !d.starts_with('-') && !d.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// One `ssh_config` option, `Key=Value`.
fn valid_option(o: &str) -> bool {
    match o.split_once('=') {
        Some((k, v)) => !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric()) && !v.is_empty() && !v.chars().any(char::is_control),
        None => false,
    }
}

/// What the page sends to register a WSS core.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WssRequest {
    pub name: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub account: String,
    #[serde(default)]
    pub behind_proxy: bool,
    /// Make it the active core (also when no core is active).
    #[serde(default)]
    pub activate: bool,
    #[serde(default)]
    pub connect_at_start: bool,
}

/// What the page sends to register an SSH core.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshRequest {
    pub name: Option<String>,
    pub destination: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub forward_x11: bool,
    /// With `forward_x11`: trusted forwarding (`-Y`) instead of the untrusted default; ignored without it.
    #[serde(default)]
    pub x11_trusted: bool,
    #[serde(default)]
    pub forward_agent: bool,
    #[serde(default)]
    pub activate: bool,
    #[serde(default)]
    pub connect_at_start: bool,
}

/// What the page sends to register a core on a Windows computer reached over RDP.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpRequest {
    pub name: Option<String>,
    pub host: String,
    /// Default 3389.
    pub port: Option<u16>,
    /// The Windows account, `user` or `DOMAIN\user`.
    pub account: String,
    #[serde(default)]
    pub activate: bool,
    #[serde(default)]
    pub connect_at_start: bool,
}

/// What the page changes of a registered SSH core's forwarding (`core_set_forwarding`); what it leaves out stays.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ForwardingChange {
    pub forward_agent: Option<bool>,
    pub forward_x11: Option<bool>,
    pub x11_trusted: Option<bool>,
}

/// The answer of `core_set_forwarding`.
#[derive(Debug, Serialize)]
pub struct ForwardingResult {
    /// When the new settings take effect: always `next_link`. The link that is up was made with the old ones; the
    /// person's "Try again" (`core_link_retry`) links the core again at once with the new ones.
    pub applies: &'static str,
    /// Whether the window holds a link to the core now (the page then offers to link again).
    pub linked: bool,
    /// The list, with the new settings.
    pub view: View,
}

/// The target and the name of a WSS core, checked.
pub fn wss_target(r: &WssRequest) -> Result<(Target, String), PageError> {
    let host = r.host.trim().trim_end_matches('.').to_ascii_lowercase();
    let account = r.account.trim();
    if !valid_host(&host) {
        return Err(invalid("core_host_invalid"));
    }
    if !valid_account(account) {
        return Err(invalid("core_account_invalid"));
    }
    let port = r.port.unwrap_or(wss::PORT);
    if port == 0 {
        return Err(invalid("core_port_invalid"));
    }
    let name = clean_name(r.name.as_deref(), format!("{account}@{host}"))?;
    Ok((Target { host, port, account: account.to_string(), behind_proxy: r.behind_proxy }, name))
}

/// The id of a WSS core: the same jumphost, port and account is the same core.
pub fn wss_id(t: &Target) -> String {
    format!("wss:{}@{}:{}", t.account, t.host, t.port)
}

/// The entry of a paired WSS core.
pub fn wss_entry(target: &Target, name: String, paired: Paired, connect_at_start: bool) -> Entry {
    Entry {
        id: wss_id(target),
        name,
        address: Address::Wss {
            host: target.host.clone(),
            port: target.port,
            account: target.account.clone(),
            behind_proxy: target.behind_proxy,
            authority: base64::engine::general_purpose::STANDARD.encode(&paired.authority),
        },
        instance: Some(paired.instance),
        core_host: Some(paired.host),
        core_account: Some(paired.account),
        device_id: None,
        connect_at_start,
        web_local: false,
    }
}

/// The `ssh_config` options of an SSH core, trimmed, without empty lines and each checked (`core_option_invalid`). The
/// core wizard's probe and installation take their options through this too, so they refuse what the link refuses.
pub fn clean_options(raw: &[String]) -> Result<Vec<String>, PageError> {
    let options: Vec<String> = raw.iter().map(|o| o.trim().to_string()).filter(|o| !o.is_empty()).collect();
    if !options.iter().all(|o| valid_option(o)) {
        return Err(invalid("core_option_invalid"));
    }
    Ok(options)
}

/// The entry of an SSH core, checked.
pub fn ssh_entry(r: &SshRequest) -> Result<Entry, PageError> {
    let destination = r.destination.trim();
    if !valid_destination(destination) {
        return Err(invalid("core_destination_invalid"));
    }
    let options = clean_options(&r.options)?;
    Ok(Entry {
        id: format!("ssh:{destination}"),
        name: clean_name(r.name.as_deref(), destination.to_string())?,
        address: Address::Ssh { destination: destination.to_string(), options, forward_x11: r.forward_x11, x11_trusted: r.forward_x11 && r.x11_trusted, forward_agent: r.forward_agent },
        instance: None,
        core_host: None,
        core_account: None,
        device_id: None,
        connect_at_start: r.connect_at_start,
        web_local: false,
    })
}

/// A Windows account name, `user` or `DOMAIN\user`: none of the characters Windows refuses in one, no control
/// characters, at most one backslash.
fn valid_windows_account(a: &str) -> bool {
    let (domain, user) = a.split_once('\\').unwrap_or(("", a));
    let ok = |part: &str| !part.chars().any(|c| c.is_control() || "\"/\\[]:;|=,+*?<>".contains(c));
    !user.is_empty() && a.chars().count() <= 104 && ok(domain) && ok(user) && user.trim() == user
}

/// The entry of an RDP core, checked.
pub fn rdp_entry(r: &RdpRequest) -> Result<Entry, PageError> {
    let host = r.host.trim().trim_end_matches('.').to_ascii_lowercase();
    let account = r.account.trim();
    if !valid_host(&host) {
        return Err(invalid("core_host_invalid"));
    }
    if !valid_windows_account(account) {
        return Err(invalid("core_account_invalid"));
    }
    let port = r.port.unwrap_or(partnerit_rdp::DEFAULT_PORT);
    if port == 0 {
        return Err(invalid("core_port_invalid"));
    }
    Ok(Entry {
        id: format!("rdp:{account}@{host}:{port}"),
        name: clean_name(r.name.as_deref(), format!("{account}@{host}"))?,
        address: Address::Rdp { host, port, account: account.to_string() },
        instance: None,
        core_host: None,
        core_account: None,
        device_id: None,
        connect_at_start: r.connect_at_start,
        web_local: false,
    })
}

// ---- the list the page reads

/// One row of the list as the page shows it. The pinned authority stays in the window.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub id: String,
    /// `local`, `wss`, `ssh` or `rdp`.
    pub transport: &'static str,
    /// Empty for the local core: the page names it.
    pub name: Option<String>,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// A WSS core only: the core's TLS terminates at a proxy in front of it (the pairing form shows and keeps it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behind_proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_x11: Option<bool>,
    /// With `forward_x11`: trusted forwarding (`-Y`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x11_trusted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_agent: Option<bool>,
    /// The core as it named itself when the window paired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core: Option<Value>,
    /// The local core: whether its program is installed and whether it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<LocalCore>,
    /// The window links the core at its start (the local core always).
    pub connect_at_start: bool,
    /// The person's switch for the local-browser mode of the core (`core_set_web_local`); the local core has none.
    pub web_local: bool,
    /// The state of the window's link to the core; absent while the window holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkState>,
    /// The core's login in the server mode, as the window knows it (see the module).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<Value>,
    /// The window's single sign-on of the core by delegation from another core of the list (`sso.rs`), server mode
    /// only; absent while the window has not tried it on this core.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
    /// The last logout did not reach the core, and the core has its login by the last thing the window knows of it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub logout_left: bool,
}

/// The view of `cores_list` and the event `cores-changed`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct View {
    pub cores: Vec<Row>,
    pub active: Option<String>,
    /// No core at all: the page opens the registration.
    pub setup_needed: bool,
}

pub fn view(file: &CoresFile, local: LocalCore, active: Option<&str>) -> View {
    let mut cores = Vec::new();
    if local.found() {
        cores.push(Row {
            id: LOCAL.into(),
            transport: "local",
            name: None,
            active: active == Some(LOCAL),
            host: None,
            port: None,
            account: None,
            behind_proxy: None,
            destination: None,
            options: None,
            forward_x11: None,
            x11_trusted: None,
            forward_agent: None,
            core: None,
            local: Some(local),
            connect_at_start: true,
            web_local: false,
            link: None,
            login: None,
            delegation: None,
            logout_left: false,
        });
    }
    for e in &file.cores {
        let core = e.instance.as_ref().map(|i| json!({ "instance": i, "host": e.core_host, "account": e.core_account }));
        let mut row = Row {
            id: e.id.clone(),
            transport: "wss",
            name: Some(e.name.clone()),
            active: active == Some(e.id.as_str()),
            host: None,
            port: None,
            account: None,
            behind_proxy: None,
            destination: None,
            options: None,
            forward_x11: None,
            x11_trusted: None,
            forward_agent: None,
            core,
            local: None,
            connect_at_start: e.connect_at_start,
            web_local: e.web_local,
            link: None,
            login: None,
            delegation: None,
            logout_left: false,
        };
        match &e.address {
            Address::Wss { host, port, account, behind_proxy, .. } => {
                row.host = Some(host.clone());
                row.port = Some(*port);
                row.account = Some(account.clone());
                row.behind_proxy = Some(*behind_proxy);
            }
            Address::Ssh { destination, options, forward_x11, x11_trusted, forward_agent } => {
                row.transport = "ssh";
                row.destination = Some(destination.clone());
                row.options = Some(options.clone());
                row.forward_x11 = Some(*forward_x11);
                row.x11_trusted = Some(*x11_trusted);
                row.forward_agent = Some(*forward_agent);
            }
            Address::Rdp { host, port, account } => {
                row.transport = "rdp";
                row.host = Some(host.clone());
                row.port = Some(*port);
                row.account = Some(account.clone());
            }
        }
        cores.push(row);
    }
    let setup_needed = cores.is_empty();
    View { cores, active: active.map(str::to_string), setup_needed }
}

/// The list in the window: the file, the local core found at the start, the active core.
pub struct Cores {
    dir: PathBuf,
    state: Mutex<CoresState>,
}

struct CoresState {
    file: CoresFile,
    local: LocalCore,
    active: Option<String>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn not_saved(e: io::Error) -> PageError {
    PageError { code: "settings_not_saved".into(), data: json!({ "detail": e.to_string() }) }
}

impl Cores {
    pub fn new(dir: &Path) -> Arc<Cores> {
        Arc::new(Cores { dir: dir.to_path_buf(), state: Mutex::new(CoresState { file: load(dir), local: LocalCore { installed: false, running: false }, active: None }) })
    }

    /// Takes what the window found of the local core and chooses the active core; its id, `None` without a core.
    pub fn found(&self, local: LocalCore) -> Option<String> {
        let mut st = lock(&self.state);
        st.local = local;
        st.active = choose_active(&st.file, local.found());
        st.active.clone()
    }

    /// The cores the window links at its start: the local core when it is found, the active core, and every core set
    /// to connect at start.
    pub fn to_open(&self) -> Vec<String> {
        let st = lock(&self.state);
        let mut ids: Vec<String> = Vec::new();
        if st.local.found() {
            ids.push(LOCAL.to_string());
        }
        ids.extend(st.active.iter().cloned());
        ids.extend(st.file.cores.iter().filter(|c| c.connect_at_start).map(|c| c.id.clone()));
        let mut seen = std::collections::BTreeSet::new();
        ids.retain(|id| seen.insert(id.clone()));
        ids
    }

    /// Takes what the window found of the local core and keeps the active core.
    pub fn note_local(&self, local: LocalCore) {
        lock(&self.state).local = local;
    }

    pub fn active(&self) -> Option<String> {
        lock(&self.state).active.clone()
    }

    pub fn entry(&self, id: &str) -> Option<Entry> {
        lock(&self.state).file.cores.iter().find(|c| c.id == id).cloned()
    }

    /// The endpoint of a core on the list.
    pub fn endpoint(&self, id: &str) -> Option<Endpoint> {
        if id == LOCAL {
            return lock(&self.state).local.found().then_some(Endpoint::Local);
        }
        self.entry(id).and_then(|e| e.endpoint())
    }

    /// Makes `id` the active core and keeps the choice.
    pub fn activate(&self, id: &str) -> Result<(), PageError> {
        self.endpoint(id).ok_or_else(|| PageError::new("core_not_found"))?;
        let mut st = lock(&self.state);
        let mut file = st.file.clone();
        file.active = Some(id.to_string());
        save(&self.dir, &file).map_err(not_saved)?;
        st.file = file;
        st.active = Some(id.to_string());
        Ok(())
    }

    /// Adds an entry, or replaces the one with its id (a new registration of the same core). What the registration
    /// does not carry stays with the core: the person's local-browser switch (`web_local`) and the device an
    /// older version recorded (`device_id`), which names the core's token copy of that time.
    pub fn put(&self, mut entry: Entry) -> Result<(), PageError> {
        let mut st = lock(&self.state);
        let mut file = st.file.clone();
        match file.cores.iter_mut().find(|c| c.id == entry.id) {
            Some(c) => {
                entry.web_local = c.web_local;
                if entry.device_id.is_none() {
                    entry.device_id = c.device_id.clone();
                }
                *c = entry;
            }
            None => file.cores.push(entry),
        }
        save(&self.dir, &file).map_err(not_saved)?;
        st.file = file;
        Ok(())
    }

    /// A new pairing of a WSS core: as `put`, and a core that is already registered keeps its name when the person
    /// typed none (`name_typed` false). Pairing renews the authority, the instance and the core's host and account; the
    /// proxy flag and `connect_at_start` are the form's values (it showed the present ones), so they stand.
    pub fn put_pairing(&self, mut entry: Entry, name_typed: bool) -> Result<(), PageError> {
        if !name_typed {
            if let Some(old) = lock(&self.state).file.cores.iter().find(|c| c.id == entry.id) {
                entry.name = old.name.clone();
            }
        }
        self.put(entry)
    }

    /// Changes the forwarding settings of the registered SSH core `id` and keeps them; the entry as it is now. Only the
    /// settings named in `change` change. Trusted forwarding is kept only while forwarding is on. The link that is up
    /// keeps what it was made with: the new settings are the next link's.
    pub fn set_forwarding(&self, id: &str, change: &ForwardingChange) -> Result<Entry, PageError> {
        let mut st = lock(&self.state);
        let mut file = st.file.clone();
        let entry = file.cores.iter_mut().find(|c| c.id == id).ok_or_else(|| PageError::new("core_not_found"))?;
        let Address::Ssh { forward_x11, x11_trusted, forward_agent, .. } = &mut entry.address else { return Err(PageError::new("core_not_ssh")) };
        if let Some(a) = change.forward_agent {
            *forward_agent = a;
        }
        if let Some(x) = change.forward_x11 {
            *forward_x11 = x;
        }
        if let Some(t) = change.x11_trusted {
            *x11_trusted = t;
        }
        *x11_trusted = *x11_trusted && *forward_x11;
        let entry = entry.clone();
        save(&self.dir, &file).map_err(not_saved)?;
        st.file = file;
        Ok(entry)
    }

    /// Sets whether the registered core `id` is linked at the window's start (`connect_at_start`) and keeps it; the
    /// entry as it is now. The local core is found at every start and has no entry: `core_not_found`.
    pub fn set_connect_at_start(&self, id: &str, connect: bool) -> Result<Entry, PageError> {
        let mut st = lock(&self.state);
        let mut file = st.file.clone();
        let entry = file.cores.iter_mut().find(|c| c.id == id).ok_or_else(|| PageError::new("core_not_found"))?;
        entry.connect_at_start = connect;
        let entry = entry.clone();
        save(&self.dir, &file).map_err(not_saved)?;
        st.file = file;
        Ok(entry)
    }

    /// Sets whether the registered core `id` runs its web sessions' browsers on this computer (`web_local`) and keeps it;
    /// the entry as it is now. The local core has no entry: `core_not_found`.
    pub fn set_web_local(&self, id: &str, on: bool) -> Result<Entry, PageError> {
        let mut st = lock(&self.state);
        let mut file = st.file.clone();
        let entry = file.cores.iter_mut().find(|c| c.id == id).ok_or_else(|| PageError::new("core_not_found"))?;
        entry.web_local = on;
        let entry = entry.clone();
        save(&self.dir, &file).map_err(not_saved)?;
        st.file = file;
        Ok(entry)
    }

    /// Every registered core's choice, for the links to tell their cores.
    pub fn web_local_choices(&self) -> Vec<(String, bool)> {
        lock(&self.state).file.cores.iter().map(|c| (c.id.clone(), c.web_local)).collect()
    }

    /// Removes an entry; when it was active, the next core is chosen as at the start. The active core's id after it.
    pub fn remove(&self, id: &str) -> Result<Option<String>, PageError> {
        let mut st = lock(&self.state);
        let mut file = st.file.clone();
        file.cores.retain(|c| c.id != id);
        if file.active.as_deref() == Some(id) {
            file.active = None;
        }
        save(&self.dir, &file).map_err(not_saved)?;
        st.file = file;
        if st.active.as_deref() == Some(id) {
            st.active = choose_active(&st.file, st.local.found());
        }
        Ok(st.active.clone())
    }

    /// Records a device as versions up to v0.2.11 did.
    #[cfg(test)]
    fn record_device(&self, core: &str, device_id: &str) {
        let mut st = lock(&self.state);
        st.file.cores.iter_mut().find(|c| c.id == core).unwrap().device_id = Some(device_id.into());
        save(&self.dir, &st.file).unwrap();
    }

    /// The devices an older version recorded, by core (`token_copy.rs`).
    pub fn recorded_devices(&self) -> std::collections::BTreeMap<String, String> {
        lock(&self.state).file.cores.iter().filter_map(|c| Some((c.id.clone(), c.device_id.clone()?))).collect()
    }

    pub fn view(&self) -> View {
        let st = lock(&self.state);
        view(&st.file, st.local, st.active.as_deref())
    }
}

// ---- commands of the page

/// The list of cores, each row with its link and login.
#[tauri::command]
pub fn cores_list(controller: State<'_, Arc<Controller>>) -> View {
    controller.cores_view()
}

/// This window's own public key as a core lists it (`partnerit-core windows list`, and the question of another window that
/// confirms the pairing), so that the person can compare the two.
#[tauri::command]
pub async fn window_key(controller: State<'_, Arc<Controller>>) -> Result<String, ApiErrorOut> {
    controller.window_key().await
}

/// Looks for the local core again (it may have been installed or started since); links the chosen core when none was.
#[tauri::command]
pub fn cores_detect(controller: State<'_, Arc<Controller>>) -> View {
    controller.inner().clone().detect_cores()
}

/// Pairs with a WSS core with the typed code, pins its authority and puts it on the list.
#[tauri::command]
pub async fn core_register_wss(controller: State<'_, Arc<Controller>>, core: WssRequest, code: String) -> Result<View, ApiErrorOut> {
    controller.inner().clone().register_wss(core, code).await
}

/// Puts an SSH core on the list.
#[tauri::command]
pub async fn core_register_ssh(controller: State<'_, Arc<Controller>>, core: SshRequest) -> Result<View, ApiErrorOut> {
    controller.inner().clone().register_ssh(core).await
}

/// Puts a core on a Windows computer, reached over RDP, on the list. Its first link logs on to the account's session,
/// asks the person for the server certificate and the password (`rdp-prompts`) and pairs inside that connection.
#[tauri::command]
pub async fn core_register_rdp(controller: State<'_, Arc<Controller>>, core: RdpRequest) -> Result<View, ApiErrorOut> {
    controller.inner().clone().register_rdp(core).await
}

/// Changes the forwarding of a registered SSH core: `forwardAgent`, `forwardX11` and `x11Trusted`, each only when
/// given. The new settings apply to the next link of the core (`applies: "next_link"`); a link that is up keeps the old
/// ones until the core is linked again (`core_link_retry`). Answers `{applies, linked, view}`; `core_not_found` and
/// `core_not_ssh` otherwise.
#[tauri::command]
pub fn core_set_forwarding(controller: State<'_, Arc<Controller>>, id: String, forward_agent: Option<bool>, forward_x11: Option<bool>, x11_trusted: Option<bool>) -> Result<ForwardingResult, ApiErrorOut> {
    controller.set_forwarding(&id, &ForwardingChange { forward_agent, forward_x11, x11_trusted })
}

/// Changes whether a registered core is linked at the window's start (`connectAtStart`). It takes effect at the next
/// start of the window: the links that are up stay as they are. Answers the list (`cores_list`); `core_not_found`
/// when the id is not on the list (the local core has no entry).
#[tauri::command]
pub fn core_set_connect_at_start(controller: State<'_, Arc<Controller>>, id: String, connect_at_start: bool) -> Result<View, ApiErrorOut> {
    controller.set_connect_at_start(&id, connect_at_start)
}

/// Changes whether the web sessions of a registered core run their browser on this computer (`webLocal`; off by
/// default). The window tells the core at once when it is linked and on every later link (`core_web_local_set`,
/// `PROTOCOL.md` section 5.9); the core's own `web_local` setting applies only until a window has linked it. Answers
/// the list (`cores_list`); `core_not_found` when the id is not on the list (the local core has no entry).
#[tauri::command]
pub fn core_set_web_local(controller: State<'_, Arc<Controller>>, id: String, web_local: bool) -> Result<View, ApiErrorOut> {
    controller.set_web_local(&id, web_local)
}

/// Revokes the window's key on a core and removes it from the list (`force`: remove it also when the core cannot be
/// reached). Answers whether the key was revoked.
#[tauri::command]
pub async fn core_unregister(controller: State<'_, Arc<Controller>>, id: String, force: Option<bool>) -> Result<Value, ApiErrorOut> {
    controller.inner().clone().unregister_core(&id, force.unwrap_or(false)).await
}

/// Makes the chosen core the active one (the page shows its workspace) and links it when it is not linked; the other
/// links stay.
#[tauri::command]
pub async fn core_activate(controller: State<'_, Arc<Controller>>, id: String) -> Result<View, ApiErrorOut> {
    controller.inner().clone().activate_core(&id).await
}

/// Links a core again after a failed or lost link (`id`, else the active core); unlike `core_activate` it leaves the
/// list and the active core in the settings file as they are.
#[tauri::command]
pub fn core_link_retry(controller: State<'_, Arc<Controller>>, id: Option<String>) -> Result<View, ApiErrorOut> {
    controller.inner().retry_link(id.as_deref())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn paired() -> Paired {
        Paired { authority: vec![1, 2, 3], instance: "i-1".into(), host: "jump".into(), account: "op".into() }
    }

    #[test]
    fn the_active_core_is_the_chosen_one_else_the_local_one_else_the_first() {
        let t = Target::new("jump.example", "op");
        let mut file = CoresFile { active: None, cores: vec![wss_entry(&t, "a".into(), paired(), false)] };
        assert_eq!(choose_active(&file, true).as_deref(), Some(LOCAL));
        assert_eq!(choose_active(&file, false).as_deref(), Some("wss:op@jump.example:7443"));
        file.active = Some("wss:op@jump.example:7443".into());
        assert_eq!(choose_active(&file, true).as_deref(), Some("wss:op@jump.example:7443"));
        file.active = Some(LOCAL.into());
        assert_eq!(choose_active(&file, false).as_deref(), Some("wss:op@jump.example:7443"), "a local core that is gone is not chosen");
        assert_eq!(choose_active(&CoresFile::default(), false), None, "no core: the registration");
    }

    /// V04: a new pairing of a registered core renews what pairing is for and keeps what the person set.
    #[test]
    fn pairing_a_registered_core_again_keeps_its_settings() {
        let dir = tempfile::tempdir().unwrap();
        let cores = Cores::new(dir.path());
        let proxied = Target { behind_proxy: true, ..Target::new("jump.example", "op") };
        cores.put(wss_entry(&proxied, "Jump".into(), paired(), true)).unwrap();
        cores.set_web_local("wss:op@jump.example:7443", true).unwrap();
        cores.record_device("wss:op@jump.example:7443", "dev-1");
        let row = &cores.view().cores[0];
        assert_eq!(row.behind_proxy, Some(true), "the page can show the present value");
        assert_eq!(serde_json::to_value(row).unwrap()["behind_proxy"], true);

        // The form was opened with the present values, the person typed no other name: the request carries the
        // proxy flag and the start choice as shown, and the new pairing's authority, instance and account.
        let fresh = Paired { authority: vec![9, 9], instance: "i-2".into(), host: "jump2".into(), account: "op2".into() };
        cores.put_pairing(wss_entry(&proxied, "op@jump.example".into(), fresh, true), false).unwrap();
        let entry = load(dir.path()).cores.remove(0);
        assert_eq!(entry.name, "Jump", "the name stays unless the person typed another");
        assert!(entry.web_local, "the local-browser switch is kept");
        assert_eq!(entry.device_id.as_deref(), Some("dev-1"), "the recorded device is kept: it names the token copy of an older version");
        assert!(entry.connect_at_start);
        assert_eq!((entry.instance.as_deref(), entry.core_host.as_deref(), entry.core_account.as_deref()), (Some("i-2"), Some("jump2"), Some("op2")), "renewed");
        let Address::Wss { behind_proxy, authority, .. } = &entry.address else { panic!("a WSS entry") };
        assert!(*behind_proxy, "behind a proxy stays");
        assert_eq!(authority, "CQk=", "the authority is the new one");

        // A name the person typed replaces the old one, and the form's changed values stand.
        let direct = Target::new("jump.example", "op");
        cores.put_pairing(wss_entry(&direct, "Renamed".into(), paired(), false), true).unwrap();
        let entry = load(dir.path()).cores.remove(0);
        assert_eq!(entry.name, "Renamed");
        assert!(!entry.connect_at_start);
        assert!(matches!(entry.address, Address::Wss { behind_proxy: false, .. }));
        assert!(entry.web_local, "still kept");
    }

    /// V04: registering an SSH core again loses nothing the form does not carry either.
    #[test]
    fn registering_an_ssh_core_again_keeps_its_web_local_switch_and_device() {
        let dir = tempfile::tempdir().unwrap();
        let cores = Cores::new(dir.path());
        let ssh = |opts: &[&str]| ssh_entry(&SshRequest { name: None, destination: "op@db1".into(), options: opts.iter().map(|s| s.to_string()).collect(), forward_x11: false, x11_trusted: false, forward_agent: false, activate: false, connect_at_start: false }).unwrap();
        cores.put(ssh(&[])).unwrap();
        cores.set_web_local("ssh:op@db1", true).unwrap();
        cores.record_device("ssh:op@db1", "dev-2");
        cores.put(ssh(&["Port=2222"])).unwrap();
        let entry = load(dir.path()).cores.remove(0);
        assert!(matches!(&entry.address, Address::Ssh { options, .. } if options == &["Port=2222"]), "the form's options stand");
        assert!(entry.web_local);
        assert_eq!(entry.device_id.as_deref(), Some("dev-2"));
    }

    #[test]
    fn the_list_stores_what_a_link_needs_and_no_secret() {
        let dir = tempfile::tempdir().unwrap();
        let cores = Cores::new(dir.path());
        assert_eq!(cores.found(LocalCore { installed: false, running: false }), None);
        assert!(cores.view().setup_needed);
        let t = Target::new("jump.example", "op");
        cores.put(wss_entry(&t, "Jump".into(), paired(), false)).unwrap();
        let ssh = ssh_entry(&SshRequest { name: None, destination: "op@db1".into(), options: vec!["Port=2222".into()], forward_x11: false, x11_trusted: false, forward_agent: false, activate: false, connect_at_start: true }).unwrap();
        cores.put(ssh).unwrap();
        let text = std::fs::read_to_string(dir.path().join(FILE_NAME)).unwrap();
        let stored: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(stored["cores"][0]["transport"], "wss");
        assert_eq!(stored["cores"][0]["authority"], "AQID");
        assert_eq!(stored["cores"][1], json!({ "id": "ssh:op@db1", "name": "op@db1", "transport": "ssh", "destination": "op@db1", "options": ["Port=2222"], "forward_x11": false, "x11_trusted": false, "forward_agent": false, "instance": null, "core_host": null, "core_account": null, "device_id": null, "connect_at_start": true, "web_local": false }));
        assert_eq!(cores.found(LocalCore { installed: true, running: false }).as_deref(), Some(LOCAL));
        assert_eq!(cores.to_open(), ["local", "ssh:op@db1"], "the local core, the active one and those set to connect at start");
        let v = cores.view();
        assert_eq!(v.cores.iter().map(|r| (r.id.as_str(), r.transport, r.active)).collect::<Vec<_>>(), [("local", "local", true), ("wss:op@jump.example:7443", "wss", false), ("ssh:op@db1", "ssh", false)]);
        let page = serde_json::to_value(&v).unwrap();
        assert!(page["cores"][1].get("authority").is_none(), "the pinned authority stays in the window");
        // The choice is kept; removing the active core chooses the next one.
        cores.activate("wss:op@jump.example:7443").unwrap();
        assert_eq!(cores.endpoint("wss:op@jump.example:7443"), Some(Endpoint::Wss { target: t, authority: vec![1, 2, 3] }));
        assert_eq!(load(dir.path()).active.as_deref(), Some("wss:op@jump.example:7443"));
        assert_eq!(cores.to_open(), ["local", "wss:op@jump.example:7443", "ssh:op@db1"]);
        cores.record_device("ssh:op@db1", "partnerit_dev_1");
        assert_eq!(load(dir.path()).cores[1].device_id.as_deref(), Some("partnerit_dev_1"), "the device is kept on its own core's entry");
        assert_eq!(Cores::new(dir.path()).recorded_devices(), [("ssh:op@db1".to_string(), "partnerit_dev_1".to_string())].into());
        assert_eq!(cores.remove("wss:op@jump.example:7443").unwrap().as_deref(), Some(LOCAL));
        assert_eq!(load(dir.path()).active, None);
        assert_eq!(cores.activate("nothing").unwrap_err().code, "core_not_found");
    }

    #[test]
    fn an_rdp_core_is_stored_with_its_host_port_and_account_and_no_secret() {
        let dir = tempfile::tempdir().unwrap();
        let cores = Cores::new(dir.path());
        let r = |host: &str, account: &str| RdpRequest { name: None, host: host.into(), port: None, account: account.into(), activate: false, connect_at_start: false };
        let entry = rdp_entry(&r("Win11.Example.", "LAB\\tester")).unwrap();
        assert_eq!(entry.id, "rdp:LAB\\tester@win11.example:3389");
        cores.put(entry).unwrap();
        let stored: Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join(FILE_NAME)).unwrap()).unwrap();
        assert_eq!(stored["cores"][0], json!({ "id": "rdp:LAB\\tester@win11.example:3389", "name": "LAB\\tester@win11.example", "transport": "rdp", "host": "win11.example", "port": 3389, "account": "LAB\\tester", "instance": null, "core_host": null, "core_account": null, "device_id": null, "connect_at_start": false, "web_local": false }));
        assert_eq!(cores.endpoint("rdp:LAB\\tester@win11.example:3389"), Some(Endpoint::Rdp { target: crate::rdp_link::RdpTarget { host: "win11.example".into(), port: 3389, account: "LAB\\tester".into() } }));
        let row = cores.view().cores.into_iter().find(|r| r.transport == "rdp").unwrap();
        assert_eq!((row.host.as_deref(), row.port, row.account.as_deref()), (Some("win11.example"), Some(3389), Some("LAB\\tester")));
        for (host, account, code) in [("bad host", "u", "core_host_invalid"), ("h", "", "core_account_invalid"), ("h", "a\\b\\c", "core_account_invalid"), ("h", "u<x>", "core_account_invalid")] {
            assert_eq!(rdp_entry(&r(host, account)).unwrap_err().code, code, "{host} {account}");
        }
    }

    #[test]
    fn the_forwarding_of_an_ssh_core_is_changed_kept_and_read_by_the_next_link() {
        let dir = tempfile::tempdir().unwrap();
        let cores = Cores::new(dir.path());
        cores.put(wss_entry(&Target::new("jump.example", "op"), "Jump".into(), paired(), false)).unwrap();
        let ssh = |x11: bool, trusted: bool| SshRequest { name: None, destination: "op@db1".into(), options: vec![], forward_x11: x11, x11_trusted: trusted, forward_agent: false, activate: false, connect_at_start: false };
        cores.put(ssh_entry(&ssh(false, true)).unwrap()).unwrap();
        let mode = |c: &Cores| match c.endpoint("ssh:op@db1") {
            Some(Endpoint::Ssh { x11, forward_agent, .. }) => (x11, forward_agent),
            other => panic!("{other:?}"),
        };
        assert_eq!(mode(&cores), (X11Mode::Off, false), "forwarding is off by default, and trust without forwarding means nothing");
        let change = |a: Option<bool>, x: Option<bool>, t: Option<bool>| ForwardingChange { forward_agent: a, forward_x11: x, x11_trusted: t };
        cores.set_forwarding("ssh:op@db1", &change(None, Some(true), None)).unwrap();
        assert_eq!(mode(&cores), (X11Mode::Untrusted, false), "untrusted is what turning X11 on means");
        cores.set_forwarding("ssh:op@db1", &change(Some(true), None, Some(true))).unwrap();
        assert_eq!(mode(&cores), (X11Mode::Trusted, true));
        let entry = cores.set_forwarding("ssh:op@db1", &change(None, Some(false), None)).unwrap();
        assert_eq!(mode(&cores), (X11Mode::Off, true), "agent forwarding is the entry's own choice and stays");
        assert!(matches!(entry.address, Address::Ssh { x11_trusted: false, .. }), "trust does not outlive forwarding");
        let stored = load(dir.path());
        assert!(matches!(&stored.cores[1].address, Address::Ssh { forward_x11: false, forward_agent: true, .. }), "kept in the file");
        assert_eq!(cores.set_forwarding("ssh:nobody", &ForwardingChange::default()).unwrap_err().code, "core_not_found");
        assert_eq!(cores.set_forwarding("wss:op@jump.example:7443", &ForwardingChange::default()).unwrap_err().code, "core_not_ssh");
        let row = cores.view().cores.into_iter().find(|r| r.id == "ssh:op@db1").unwrap();
        assert_eq!((row.forward_x11, row.x11_trusted, row.forward_agent), (Some(false), Some(false), Some(true)));
    }

    #[test]
    fn whether_a_core_links_at_the_start_is_changed_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let cores = Cores::new(dir.path());
        let ssh = SshRequest { name: None, destination: "op@db1".into(), options: vec![], forward_x11: false, x11_trusted: false, forward_agent: false, activate: false, connect_at_start: false };
        cores.put(ssh_entry(&ssh).unwrap()).unwrap();
        let entry = cores.set_connect_at_start("ssh:op@db1", true).unwrap();
        assert!(entry.connect_at_start);
        assert!(load(dir.path()).cores.iter().any(|c| c.id == "ssh:op@db1" && c.connect_at_start), "kept in the file");
        assert!(!cores.set_connect_at_start("ssh:op@db1", false).unwrap().connect_at_start);
        assert_eq!(cores.set_connect_at_start("ssh:nobody", true).unwrap_err().code, "core_not_found");
    }

    #[test]
    fn the_local_browser_switch_is_off_by_default_kept_in_the_file_and_shown_in_the_row() {
        let dir = tempfile::tempdir().unwrap();
        let cores = Cores::new(dir.path());
        let ssh = SshRequest { name: None, destination: "op@db1".into(), options: vec![], forward_x11: false, x11_trusted: false, forward_agent: false, activate: false, connect_at_start: false };
        cores.put(ssh_entry(&ssh).unwrap()).unwrap();
        let row = |cores: &Cores| cores.view().cores.into_iter().find(|r| r.id == "ssh:op@db1").unwrap();
        assert!(!row(&cores).web_local);
        assert_eq!(serde_json::to_value(row(&cores)).unwrap()["web_local"], false);
        assert!(cores.set_web_local("ssh:op@db1", true).unwrap().web_local);
        assert!(row(&cores).web_local);
        assert!(load(dir.path()).cores.iter().any(|c| c.id == "ssh:op@db1" && c.web_local), "kept in the file");
        assert_eq!(cores.web_local_choices(), vec![("ssh:op@db1".to_string(), true)]);
        assert!(!cores.set_web_local("ssh:op@db1", false).unwrap().web_local);
        assert_eq!(cores.set_web_local("ssh:nobody", true).unwrap_err().code, "core_not_found");
        assert_eq!(cores.set_web_local(LOCAL, true).unwrap_err().code, "core_not_found", "the local core has no switch");
    }

    #[test]
    fn what_the_person_types_is_checked() {
        let req = |host: &str, account: &str| WssRequest { name: None, host: host.into(), port: None, account: account.into(), behind_proxy: false, activate: false, connect_at_start: false };
        let (t, name) = wss_target(&req(" Jump.Example. ", "op")).unwrap();
        assert_eq!((t.host.as_str(), t.port, t.server_name(), name.as_str()), ("jump.example", 7443, "op.jump.example".to_string(), "op@jump.example"));
        assert_eq!(wss_target(&req("jump example", "op")).unwrap_err().code, "core_host_invalid");
        assert_eq!(wss_target(&req("-jump", "op")).unwrap_err().code, "core_host_invalid");
        assert_eq!(wss_target(&req("jump", "Op")).unwrap_err().code, "core_account_invalid");
        assert_eq!(wss_target(&req("jump", "op.x")).unwrap_err().code, "core_account_invalid");
        let ssh = |d: &str, o: &[&str]| SshRequest { name: None, destination: d.into(), options: o.iter().map(|s| s.to_string()).collect(), forward_x11: false, x11_trusted: false, forward_agent: false, activate: false, connect_at_start: false };
        assert_eq!(ssh_entry(&ssh("-oProxyCommand=x", &[])).unwrap_err().code, "core_destination_invalid");
        assert_eq!(ssh_entry(&ssh("op@db 1", &[])).unwrap_err().code, "core_destination_invalid");
        assert_eq!(ssh_entry(&ssh("op@db1", &["-o Port=1"])).unwrap_err().code, "core_option_invalid");
        assert!(ssh_entry(&ssh("op@db1", &["Port=2222", "User=op"])).is_ok());
    }

    /// Register, link, unregister against a core in this process that accepts WSS: the window's TCP connection is
    /// handed to the core as the front listener hands it.
    pub(crate) mod with_a_core {
        use super::*;
        use partnerit_core::config::Switches;
        use partnerit_core::login::LoginSettings;
        use partnerit_core::{Program, Settings};
        use partnerit_link::{CodeFile, WindowKeyPair};
        use partnerit_services::rt;
        use tokio::net::TcpListener;

        pub(crate) struct TestCore {
            program: Option<Program>,
            dir: tempfile::TempDir,
        }

        impl TestCore {
            fn start(server: Option<&str>) -> TestCore {
                // A server-mode core is only reported here (its work mode), never logged in.
                TestCore::start_with(server, None)
            }

            /// A core of the server mode with `server` (`None`: standalone), logged in through `login` when given.
            pub(crate) fn start_with(server: Option<&str>, login: Option<LoginSettings>) -> TestCore {
                let dir = tempfile::Builder::new().prefix("pw-").tempdir_in(if cfg!(windows) { std::env::temp_dir() } else { "/tmp".into() }).unwrap();
                let settings = Settings {
                    state_dir: dir.path().join("s"),
                    data_dir: dir.path().join("data"),
                    program: PathBuf::from("/nonexistent"),
                    resource_dir: None,
                    env: vec![("PATH".into(), "/usr/bin:/bin".into())],
                    hooks: Default::default(),
                    kube: None,
                    work_mode: partnerit_core::work_mode::WorkModeConfig::fixed(server.map(str::to_string)),
                    login,
                    switches: Switches { ssh: false, wss: true },
                    wss_tls: Default::default(),
                    display: false,
                    web_local: false,
                };
                let program = rt::block_on(Program::start(settings)).expect("the core starts");
                TestCore { program: Some(program), dir }
            }

            /// Stops the core as a person's stop does, or as its package's upgrade.
            pub(crate) fn stop(&mut self, upgrade: bool) {
                let program = self.program.take().unwrap();
                if upgrade {
                    program.stop_for_upgrade_blocking();
                } else {
                    program.stop_blocking();
                }
            }

            /// The core's services: a test emits an event the way the core's own services do.
            pub(crate) fn services(&self) -> &Arc<partnerit_services::services::Services> {
                self.program.as_ref().unwrap().services()
            }

            pub(crate) fn code(&self) -> PairingCode {
                CodeFile::in_dir(&self.dir.path().join("s")).issue().unwrap()
            }

            /// Hands each window connection to this core, as the front listener does.
            pub(crate) fn dialer(&self) -> Dialer {
                let links = self.program.as_ref().unwrap().wss();
                Arc::new(move |_t: Target| {
                    let links = links.clone();
                    Box::pin(async move {
                        let listener = TcpListener::bind("127.0.0.1:0").await?;
                        let window = TcpStream::connect(listener.local_addr()?).await?;
                        let (accepted, _) = listener.accept().await?;
                        let std = accepted.into_std()?;
                        std.set_nonblocking(false)?;
                        links.hand(std);
                        Ok(window)
                    })
                })
            }

            fn keys(&self) -> String {
                std::fs::read_to_string(self.dir.path().join("data").join(partnerit_core::authorized::FILE)).unwrap_or_default()
            }
        }

        impl Drop for TestCore {
            fn drop(&mut self) {
                if let Some(p) = self.program.take() {
                    p.stop_blocking();
                }
            }
        }

        async fn mode(end: &WindowEnd) -> crate::core_link::CoreMode {
            let null = serde_json::value::RawValue::from_string("null".into()).unwrap();
            serde_json::from_str(end.call(crate::app_state::CORE_WORK_MODE, &null).await.unwrap().get()).unwrap()
        }

        #[test]
        fn a_core_is_registered_linked_and_unregistered_with_its_key_revoked() {
            let core = TestCore::start(None);
            let other = TestCore::start(None);
            let dir = tempfile::tempdir().unwrap();
            let cores = Cores::new(dir.path());
            let key = WindowKeyPair::generate().unwrap();
            let hello = WindowHello { id: "w-test", key: &key, resume: None, desktop: None };
            let request = WssRequest { name: Some("Jump".into()), host: "jump.test".into(), port: None, account: "operator".into(), behind_proxy: false, activate: true, connect_at_start: false };
            let (target, name) = wss_target(&request).unwrap();
            let wanted = crate::core_link::Wanted { server: None, key_store: false };
            rt::block_on(async {
                // A wrong code pairs nothing.
                let wrong = PairingCode::parse("0000-0000-0000-0000").unwrap();
                let _ = core.code();
                assert_eq!(pair_wss(&core.dialer(), &target, &wrong, &hello).await.unwrap_err().code(), "wrong_pairing_code");

                // Register: pair with the code, pin the authority, keep the entry.
                let paired = pair_wss(&core.dialer(), &target, &core.code(), &hello).await.expect("paired");
                assert_eq!(paired.authority, core.program.as_ref().unwrap().wss().authority().unwrap(), "the core's own authority is pinned");
                cores.put(wss_entry(&target, name, paired, false)).unwrap();
                assert_eq!(cores.found(LocalCore { installed: false, running: false }).as_deref(), Some("wss:operator@jump.test:7443"), "the only core is active");
                let Some(Endpoint::Wss { target: stored, authority }) = cores.endpoint("wss:operator@jump.test:7443") else { panic!("a WSS entry") };

                // Link with the pinned authority: a command reaches the core, and the work-mode rule lets it be used.
                let (welcomed, end, _q) = link_wss(&core.dialer(), &stored, &authority, &hello).await.expect("linked with the pinned authority");
                assert_eq!(welcomed.transport, partnerit_link::Transport::Wss);
                assert!(crate::core_link::remote_mode_allowed(Some(&mode(&end).await), &wanted).is_ok());
                end.close();

                // Another core's certificate is not trusted with this pin: the person must pair again.
                assert_eq!(link_wss(&other.dialer(), &stored, &authority, &hello).await.unwrap_err().code(), "untrusted_certificate");

                // Unregister: the key is revoked on the core over the link, then the entry goes.
                assert!(core.keys().contains(&key.public().to_text()));
                let (_, end, _q) = link_wss(&core.dialer(), &stored, &authority, &hello).await.unwrap();
                assert!(unpair(&end).await.expect("the core answers"), "the key was accepted");
                assert_eq!(cores.remove("wss:operator@jump.test:7443").unwrap(), None, "no core is left");
                assert!(cores.view().setup_needed);
                assert!(!core.keys().contains(&key.public().to_text()), "the key left authorized_windows");
                let e = link_wss(&core.dialer(), &stored, &authority, &hello).await.unwrap_err();
                assert_eq!(e.code(), "window_key_not_accepted", "a next link must pair again");
            });
        }

        #[test]
        fn a_remote_core_of_the_other_work_mode_is_reported_and_not_used() {
            let core = TestCore::start(Some("https://server.example"));
            let key = WindowKeyPair::generate().unwrap();
            let hello = WindowHello { id: "w-test", key: &key, resume: None, desktop: None };
            let target = Target::new("jump.test", "operator");
            rt::block_on(async {
                let paired = pair_wss(&core.dialer(), &target, &core.code(), &hello).await.expect("paired");
                let (_, end, _q) = link_wss(&core.dialer(), &target, &paired.authority, &hello).await.unwrap();
                let standalone = crate::core_link::Wanted { server: None, key_store: false };
                let (code, detail) = crate::core_link::remote_mode_allowed(Some(&mode(&end).await), &standalone).unwrap_err();
                assert_eq!(code, "core_other_mode");
                assert!(detail.contains("https://server.example"), "{detail}");
                let same = crate::core_link::Wanted { server: Some("https://server.example".into()), key_store: false };
                assert!(crate::core_link::remote_mode_allowed(Some(&mode(&end).await), &same).is_ok());
                end.close();
            });
        }
    }
}
