//! The manager's side of a web session that reaches its panel through an SSH tunnel (job-vygv; `tmux_web_open`'s and
//! `user_web_open`'s `via`), or through a `kubectl port-forward` the core runs (job-kps7; their `kubernetes`).
//!
//! A `kubernetes` tunnel is opened by the application's [`KubeTunnels`] (the knowledge layer: linked contexts, the
//! workspace rules of a cluster, the `kube_forward_*` records) and has a TCP local end on 127.0.0.1; everything below
//! (the session proxy, the relay, the certificate probe, the end with the session) is the same for both kinds.
//!
//! The tunnel is opened before the session's browser starts (and before the open lock is taken, so a password question
//! of one tunnel holds up no other open, job-0nd), named after the session (the sessions panel shows the tunnel's row
//! with it), and ends with the session; when the tunnel ends on its own, the session ends with it, as a tunnelled VNC
//! session does. Its opening, failure and closing are the SSH layer's records (`ssh_forward_opened`,
//! `ssh_forward_failed`, `ssh_forward_closed`); `web_opened` names the tunnel.
//!
//! The page keeps its real name ([`partnerit_web::route`]): only the URL's own `host:port` goes through the tunnel.
//! - Browser on the core: the browser is started with a session proxy of the core (`partnerit_web::proxy`, the one
//!   the window's local-browser sessions use) on 127.0.0.1 with a random per-session credential, which this manager
//!   answers itself when the browser meets the proxy's challenge (no question, no record: it is the application's own
//!   value, never the person's). The proxy sends the tunnelled `host:port` to the tunnel's local end and every other
//!   one straight to its host, as the browser would without a proxy. Chosen over Chromium's `--host-resolver-rules`:
//!   those map a name to an address only (not to a Unix socket, which is the SSH forward's local end on Unix since
//!   job-rrg.3, and not to another port), so they would need a TCP listener on 127.0.0.1 that every local user of a
//!   shared core computer could connect to, which is what job-rrg.3 removed. The proxy's credential keeps the tunnel
//!   this session's.
//! - Browser on the operator's computer (local placement): the core already opens every connection of that browser
//!   ([`WebManager::relay_decide`]); the tunnelled `host:port` goes to the tunnel's local end instead of a lookup.
//! - The certificate the person is asked about is read through the same tunnel (`partnerit_web::tls`).

use super::*;
use crate::responder::ReachedThrough;
use crate::tunnel::{forward_destination, BastionTunnels, IapTunnels, KubeTunnels, SsmTunnels, Tunnel, Tunnels, WebBastion, WebIap, TunnelEnd, TunnelRestarts, WebKube, WebSsm, WebThrough, WebVia, FAILURE_CODE};
use partnerit_tool_common::attempt::Attempt;
use partnerit_web::egress::ProxyCheck;
use partnerit_web::proxy::{Credential, LocalProxy, OpenError, Opener as ProxyOpener, Upstream};
use partnerit_web::route::{url_authority, LocalEnd, Route, Routes};

/// How long the core's session proxy waits for a connection to open.
const CONNECT_LIMIT: Duration = Duration::from_secs(15);

/// The tunnel of one session, with the core browser's proxy.
pub(crate) struct SessionTunnel {
    pub(crate) tunnel: Arc<dyn Tunnel>,
    pub(crate) routes: Routes,
    /// The session proxy of the core's browser, while the session runs (core placement only).
    proxy: Mutex<Option<LocalProxy>>,
    credential: OnceLock<Arc<Credential>>,
    /// The session, once it runs: its approved origins decide what else the proxy opens.
    session: SessionSlot,
    /// [`SessionTunnel::close`] was called.
    closed: AtomicBool,
}

/// An open that is given up on the way (the login ended, the agent's call was cancelled) has no session yet that would close
/// the tunnel. Its program would run on, with a local end that other accounts of this computer may reach.
impl Drop for SessionTunnel {
    fn drop(&mut self) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let tunnel = self.tunnel.clone();
            rt.spawn(async move { tunnel.close("the web session was not opened").await });
        }
    }
}

type SessionSlot = Arc<OnceLock<std::sync::Weak<Session>>>;

impl SessionTunnel {
    /// The page's own `host:port` goes to the tunnel, everything else past it.
    fn new(tunnel: Arc<dyn Tunnel>, host: String, port: u16) -> Arc<SessionTunnel> {
        let routes = Routes::new(vec![Route { host, port, end: tunnel.local_end() }]);
        Arc::new(SessionTunnel { tunnel, routes, proxy: Mutex::new(None), credential: OnceLock::new(), session: Arc::default(), closed: AtomicBool::new(false) })
    }

    pub(crate) fn set_session(&self, s: &Arc<Session>) {
        let _ = self.session.set(Arc::downgrade(s));
    }

    /// Ends the proxy and the tunnel (safe to call twice: the tunnel records its end once).
    pub(crate) async fn close(&self, reason: &str) {
        self.closed.store(true, Ordering::SeqCst);
        drop(self.proxy.lock().unwrap_or_else(|p| p.into_inner()).take());
        self.tunnel.close(reason).await;
    }

    /// What the agent's results say about it. A `kubernetes` tunnel names its context and what it forwards to.
    pub(crate) fn json(&self) -> Value {
        let tunnelled: Vec<String> = self.routes.iter().map(|r| if r.host.contains(':') { format!("[{}]:{}", r.host, r.port) } else { format!("{}:{}", r.host, r.port) }).collect();
        match self.tunnel.kind() {
            "kubernetes" => json!({"kind": "kubernetes", "context": self.tunnel.through(), "forward": self.tunnel.remote(), "tunnelled": tunnelled}),
            "aws_ssm" => json!({"kind": "aws_ssm", "profile": self.tunnel.through(), "forward": self.tunnel.remote(), "tunnelled": tunnelled}),
            "gcp_iap" => json!({"kind": "gcp_iap", "project": self.tunnel.through(), "forward": self.tunnel.remote(), "tunnelled": tunnelled}),
            "azure_bastion" => json!({"kind": "azure_bastion", "subscription": self.tunnel.through(), "forward": self.tunnel.remote(), "tunnelled": tunnelled}),
            kind => json!({"kind": kind, "via": self.tunnel.through(), "remote": self.tunnel.remote(), "tunnelled": tunnelled}),
        }
    }

    /// What it was opened with: the end that answers under the page's name.
    pub(crate) fn end(&self) -> ReachedThrough {
        ReachedThrough { kind: self.tunnel.kind(), through: self.tunnel.through(), remote: self.tunnel.remote() }
    }

    /// The local end as a person reads it.
    fn local_text(&self) -> String {
        match self.tunnel.local_end() {
            LocalEnd::Tcp(p) => format!("127.0.0.1:{p}"),
            LocalEnd::Unix(p) => p.display().to_string(),
        }
    }
}

/// What a session's tunnel connects, for a reader outside the web tools (the knowledge base, the workspace gate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelView {
    /// `ssh`, `kubernetes`, `aws_ssm` (job-m9st), `gcp_iap` (job-3ie8) or `azure_bastion` (job-jh8v).
    pub kind: &'static str,
    /// `account@host:port` of the SSH end; the context's name for `kubernetes`; the AWS profile for `aws_ssm`; the project id for `gcp_iap`; the subscription id for `azure_bastion`.
    pub through: String,
    /// The panel's `host:port` as the SSH host sees it; `<namespace>/<service|pod>/<name>:<port>` for `kubernetes`; `<instance>[/<host>]:<port>` for `aws_ssm`; `<zone>/<instance>:<port>` for `gcp_iap`; `<bastion group>/<bastion>/<VM group>/<VM>:<port>` for `azure_bastion`.
    pub remote: String,
    /// The host-key fingerprints `ssh` accepted, as printed (`SHA256:<digest> (<algorithm>)`); empty for `kubernetes`.
    pub host_fingerprints: Vec<String>,
    /// The cluster record a `kubernetes` tunnel's context reaches; the account record of an `aws_ssm` tunnel's profile, of a `gcp_iap` tunnel's project or of an `azure_bastion` tunnel's subscription.
    pub record: Option<String>,
}

/// A session's tunnel as the sessions panel lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    /// `ssh`, `kubernetes`, `aws_ssm` (job-m9st), `gcp_iap` (job-3ie8) or `azure_bastion` (job-jh8v).
    pub kind: &'static str,
    /// `account@host:port` of the SSH end; the context's name for `kubernetes`; the AWS profile for `aws_ssm`; the project id for `gcp_iap`; the subscription id for `azure_bastion`.
    pub via: String,
    /// The panel's `host:port` as the SSH host sees it; `<namespace>/<service|pod>/<name>:<port>` for `kubernetes`; `<instance>[/<host>]:<port>` for `aws_ssm`; `<zone>/<instance>:<port>` for `gcp_iap`; `<bastion group>/<bastion>/<VM group>/<VM>:<port>` for `azure_bastion`.
    pub remote: String,
    /// The local end: `127.0.0.1:<port>`, or the path of a Unix socket; empty while a core's own forward is being opened.
    pub local: String,
    /// The restarts of a core's own forward so far; `None`: none (job-kti1).
    pub restarts: Option<TunnelRestarts>,
    /// Why it could not be opened, or ended on its own; `None` while it is open and when its session was closed.
    pub end: Option<TunnelEnd>,
}

/// How long a session whose tunnel failed or ended on its own is told about after it is gone ([`WebManager::lost`]).
pub(crate) const LOST_KEPT: Duration = Duration::from_secs(300);
/// At most so many of them, the newest.
const LOST_MAX: usize = 20;

const SSH: &str = "ssh";

/// A tunnel that is being opened for a session that is not listed yet (job-r56o).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningTunnel {
    /// The name the session will have.
    pub name: String,
    pub tunnel: TunnelInfo,
}

/// One [`OpeningTunnel`], and the person's wish to stop it.
pub(crate) struct Opening {
    view: OpeningTunnel,
    stop: watch::Sender<bool>,
}

impl Opening {
    /// Stops it, without a record of its own: the login ends.
    pub(crate) fn cancel(&self) {
        self.stop.send_replace(true);
    }
}

/// Keeps an [`Opening`] listed until the session is, or the open fails or is dropped.
pub(crate) struct OpeningGuard {
    me: Weak<WebManager>,
    opening: Arc<Opening>,
}

impl Drop for OpeningGuard {
    fn drop(&mut self) {
        if let Some(m) = self.me.upgrade() {
            m.openings.lock().unwrap_or_else(|p| p.into_inner()).retain(|o| !Arc::ptr_eq(o, &self.opening));
            m.bump();
        }
    }
}

/// A name of a tunnel's way as a row shows it. It is the caller's own text and nothing has checked it yet.
fn way_text(s: &str) -> String {
    partnerit_secrets::redact(&s.chars().filter(|c| !c.is_control()).take(300).collect::<String>()).text
}

/// A failure of a tunnel opener without [`FAILURE_CODE`].
pub(crate) fn without_code(mut f: Fail) -> Fail {
    if let Some(d) = f.data.as_object_mut() {
        d.remove(FAILURE_CODE);
    }
    f
}

/// The person stopped the open.
fn stopped(opener: &Opener<'_>) -> Fail {
    match opener {
        Opener::Agent(_) => Fail::new(code::BLOCKED, "cancelled", "The user stopped this session while its tunnel was being opened. Nothing is open. Do not open it again on your own; ask the user what to do."),
        Opener::Person(_) => Fail::new(code::BUSY, "cancelled", "The person cancelled the connection. Nothing was opened."),
    }
}

/// Where a connection of a local session's browser goes (`relay.open {target: "web"}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayTarget {
    /// One of these addresses (only those the relay rule saw).
    Addresses(Vec<std::net::SocketAddr>),
    /// The session's tunnel, for its tunnelled `host:port`.
    Tunnel(LocalEnd),
}

/// The SSH end of `via` as the workspace gate names a machine.
pub(crate) fn ssh_address(via: &WebVia) -> Address {
    Address::new(via.ssh_host(), via.account())
}

/// The computers an open reaches, for the workspace's question: the URL's, the tunnel's SSH host, and the machine behind the
/// tunnel when it is named apart from the URL.
pub(crate) fn addresses(origin: &str, through: Option<&WebThrough>) -> Vec<Address> {
    let mut ends = vec![Address::new(origin, None)];
    match through {
        Some(WebThrough::Ssh(v)) => {
            ends.insert(0, ssh_address(v));
            ends.extend(v.to.as_deref().and_then(far_address));
        }
        Some(WebThrough::AwsSsm(v)) => ends.extend(v.remote_host.as_deref().and_then(far_address)),
        _ => {}
    }
    ends
}

/// The machine that `via.to` or `aws_ssm.remote_host` names, unless it is the tunnel's own end or the URL's own.
fn far_address(to: &str) -> Option<Address> {
    let to = to.trim();
    let host = partnerit_web::route::url_authority(&format!("http://{to}")).map_or_else(|| partnerit_web::route::normal_host(to), |(h, _)| h);
    let own = host.is_empty() || host == "localhost" || host.ends_with(".localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|a| crate::relay_rule::reach(a) == crate::relay_rule::Reach::Loopback);
    (!own).then(|| Address::new(to, None))
}

/// Connects to a local end.
async fn connect_end(end: &LocalEnd) -> std::io::Result<Box<dyn Upstream>> {
    match end {
        #[cfg(unix)]
        LocalEnd::Unix(p) => Ok(Box::new(tokio::net::UnixStream::connect(p).await?)),
        #[cfg(not(unix))]
        LocalEnd::Unix(_) => Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "a Unix socket on a system without Unix sockets")),
        LocalEnd::Tcp(port) => {
            let s = partnerit_web::route::connect_tcp(*port).await?;
            let _ = s.set_nodelay(true);
            Ok(Box::new(s))
        }
    }
}

/// The core proxy's opener: the tunnelled `host:port` to the tunnel's local end, any other straight to its host, when the
/// relay rule allows it: the browser's own protection of this computer and the local network does not see behind a proxy.
fn proxy_opener(routes: Routes, manager: std::sync::Weak<WebManager>, session: SessionSlot) -> ProxyOpener {
    Arc::new(move |host: String, port: u16| {
        let (routes, manager, session) = (routes.clone(), manager.clone(), session.clone());
        Box::pin(async move {
            let opened = match routes.find(&host, port).cloned() {
                Some(end) => tokio::time::timeout(CONNECT_LIMIT, connect_end(&end)).await,
                None => {
                    let m = manager.upgrade().ok_or_else(|| OpenError::Failed("the application is closing".into()))?;
                    let to = m.proxy_decide(session.get().and_then(|s| s.upgrade()), &host, port).await.map_err(|r| OpenError::Refused(r.reason.into()))?;
                    drop(m);
                    tokio::time::timeout(CONNECT_LIMIT, async {
                        let s = tokio::net::TcpStream::connect(to.as_slice()).await?;
                        let _ = s.set_nodelay(true);
                        Ok(Box::new(s) as Box<dyn Upstream>)
                    })
                    .await
                }
            };
            match opened {
                Ok(Ok(u)) => Ok(u),
                Ok(Err(e)) => Err(OpenError::Failed(e.kind().to_string())),
                Err(_) => Err(OpenError::Failed("the host did not answer in time".into())),
            }
        })
    })
}

impl Session {
    /// The ends of the session's tunnel; `None` for a session without one.
    pub fn tunnel_view(&self) -> Option<TunnelView> {
        self.tunnel.as_ref().map(|t| TunnelView { kind: t.tunnel.kind(), through: t.tunnel.through(), remote: t.tunnel.remote(), host_fingerprints: t.tunnel.host_fingerprints(), record: t.tunnel.record() })
    }

    /// The tunnel an origin is reached through in this session; `None` for a site that is reached directly.
    pub(crate) fn reached_through(&self, origin: &str) -> Option<ReachedThrough> {
        let t = self.tunnel.as_ref()?;
        let (host, port) = url_authority(origin)?;
        t.routes.find(&host, port).map(|_| t.end())
    }

    /// [`Session::reached_through`] for a document in a page: one without an address of its own (`srcdoc`) came with the page.
    pub(crate) fn document_through(&self, origin: &str, page: Option<&str>) -> Option<ReachedThrough> {
        let of = if url_authority(origin).is_some() { origin } else { page.unwrap_or(origin) };
        self.reached_through(of)
    }

    /// What a certificate of the origin is remembered under in this session. For a cluster its record counts too: the contexts
    /// of two files may have one name.
    pub(crate) fn certificate_key(&self, origin: &str) -> String {
        let mut end = self.reached_through(origin);
        if let (Some(e), Some(t)) = (&mut end, &self.tunnel) {
            if let Some(record) = t.tunnel.record().filter(|_| e.kind == "kubernetes") {
                e.through = format!("{} {record}", e.through);
            }
        }
        crate::certs::key(origin, end.as_ref())
    }

    pub(crate) fn tunnel_info(&self) -> Option<TunnelInfo> {
        self.tunnel.as_ref().map(|t| TunnelInfo { kind: t.tunnel.kind(), via: t.tunnel.through(), remote: t.tunnel.remote(), local: t.local_text(), restarts: t.tunnel.restarts(), end: self.tunnel_end.get().cloned() })
    }
}

impl WebManager {
    /// Connects the SSH layer that opens the tunnels of `via` (the application passes its `SshManager`). Without it
    /// `via` is refused.
    pub fn set_tunnels(&self, tunnels: Arc<dyn Tunnels>) -> bool {
        self.tunnels.set(tunnels).is_ok()
    }

    /// Connects the knowledge layer that opens the `kubectl port-forward`s of `kubernetes` (job-kps7). Without it
    /// `kubernetes` is refused.
    pub fn set_kube_tunnels(&self, tunnels: Arc<dyn KubeTunnels>) -> bool {
        self.kube_tunnels.set(tunnels).is_ok()
    }

    /// Connects the knowledge layer that opens the Session Manager port forwards of `aws_ssm` (job-m9st). Without it
    /// `aws_ssm` is refused.
    pub fn set_ssm_tunnels(&self, tunnels: Arc<dyn SsmTunnels>) -> bool {
        self.ssm_tunnels.set(tunnels).is_ok()
    }

    /// Connects the knowledge layer that opens the IAP TCP forwards of `gcp_iap` (job-3ie8). Without it `gcp_iap` is
    /// refused.
    pub fn set_iap_tunnels(&self, tunnels: Arc<dyn IapTunnels>) -> bool {
        self.iap_tunnels.set(tunnels).is_ok()
    }

    /// Connects the knowledge layer that opens the Azure Bastion tunnels of `azure_bastion` (job-jh8v). Without it
    /// `azure_bastion` is refused.
    pub fn set_bastion_tunnels(&self, tunnels: Arc<dyn BastionTunnels>) -> bool {
        self.bastion_tunnels.set(tunnels).is_ok()
    }

    /// The core's own forwards that are being opened, for the sessions panel (job-r56o). Not the SSH tunnels: the SSH layer
    /// lists each of them once it is there, and a second row would be of the same tunnel. [`WebManager::is_opening`] knows both.
    pub fn opening_tunnels(&self) -> Vec<OpeningTunnel> {
        self.openings.lock().unwrap_or_else(|p| p.into_inner()).iter().filter(|o| o.view.tunnel.kind != SSH).map(|o| o.view.clone()).collect()
    }

    /// Whether a session of this name is being opened through a tunnel of any kind and is not listed yet:
    /// [`WebManager::disconnect_by_user`] stops it then (job-dfbi).
    pub fn is_opening(&self, name: &str) -> bool {
        self.openings.lock().unwrap_or_else(|p| p.into_inner()).iter().any(|o| o.view.name == name)
    }

    /// Called where the tunnel of the session `name` starts to be opened: from then on the person can stop it by its name
    /// ([`WebManager::stop_opening`]), and a forward of the core's own is listed as being opened. What was kept of an earlier
    /// session of that name goes with the retry, whatever the tunnel: the page shows no tunnel row beside a web row of
    /// the same name, so the kept one would hide this one.
    pub(crate) fn opening(&self, name: &str, through: &WebThrough) -> OpeningGuard {
        if self.forget_lost(name) {
            self.bump();
        }
        let (kind, via, remote) = match (through.core_forward(), through) {
            (Some((kind, via, remote)), _) => (kind, way_text(via), way_text(&remote)),
            (None, WebThrough::Ssh(v)) => (SSH, way_text(&v.label()), way_text(v.to.as_deref().unwrap_or_default())),
            (None, _) => ("", String::new(), String::new()),
        };
        let tunnel = TunnelInfo { kind, via, remote, local: String::new(), restarts: None, end: None };
        let opening = Arc::new(Opening { view: OpeningTunnel { name: name.to_string(), tunnel }, stop: watch::channel(false).0 });
        self.openings.lock().unwrap_or_else(|p| p.into_inner()).push(opening.clone());
        self.bump();
        OpeningGuard { me: self.me.clone(), opening }
    }

    /// True when the name of the ended session `s` is in use again: another session has it, or a forward is being opened
    /// for one. Its end is not kept then ([`WebManager::keep_lost`]).
    pub(crate) fn name_reused(&self, s: &Arc<Session>) -> bool {
        let name = s.name();
        self.openings.lock().unwrap_or_else(|p| p.into_inner()).iter().any(|o| o.view.name == name) || self.all().iter().any(|x| !Arc::ptr_eq(x, s) && x.name() == name)
    }

    /// The person's Disconnect of a session whose tunnel is still being opened. False when there is none of that name.
    pub(crate) fn stop_opening(&self, name: &str, by: &str) -> bool {
        let found: Vec<Arc<Opening>> = self.openings.lock().unwrap_or_else(|p| p.into_inner()).iter().filter(|o| o.view.name == name).cloned().collect();
        for o in &found {
            if !o.stop.send_replace(true) {
                let ctx = partnerit_audit::Context { user_id: self.settings.user_id.clone(), ..Default::default() };
                record_with(&self.audit, &ctx, name, "web_disconnect", json!({"by": "user", "user": by, "opening": true}));
            }
        }
        !found.is_empty()
    }

    /// The sessions that are gone because their tunnel ended on its own, and those an agent asked for whose forward (one of
    /// the core's own) could not be opened: as [`WebManager::list`] had them last, `ENDED`, with [`TunnelInfo::end`]. A
    /// session is told about for [`LOST_KEPT`], until the open of one of its name starts, or until the person disconnects it. The
    /// person's own failed open is not among them: its dialog says why.
    pub fn lost(&self) -> Vec<SessionInfo> {
        let mut lost = self.lost.lock().unwrap_or_else(|p| p.into_inner());
        lost.retain(|(at, _)| at.elapsed() < LOST_KEPT);
        lost.iter().map(|(_, i)| i.clone()).collect()
    }

    pub(crate) fn keep_lost(&self, info: SessionInfo) {
        // A person's session that an agent had is kept without the person's part. The window says "yours again, the agent gave
        // it back" for a person's row that has lost its delegate, which is untrue here; with the delegate left in, the row
        // would offer to take the session back. Without the part it tells what it told when the row just went.
        let person = info.person.filter(|p| p.delegate.is_none()).map(|p| person::PersonInfo { requests: Vec::new(), ..p });
        let info = SessionInfo { state: "ENDED", holder: None, idle_secs: 0, paused_by: None, paused_since_ms: None, person, ..info };
        let mut lost = self.lost.lock().unwrap_or_else(|p| p.into_inner());
        lost.retain(|(_, i)| i.name != info.name);
        lost.push((std::time::Instant::now(), info));
        let over = lost.len().saturating_sub(LOST_MAX);
        lost.drain(..over);
        // The page hears of it when its time is over; without this the row would stay until something else changes.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let me = self.me.clone();
            rt.spawn(async move {
                tokio::time::sleep(LOST_KEPT + Duration::from_millis(100)).await;
                if let Some(m) = me.upgrade() {
                    m.bump();
                }
            });
        }
    }

    /// False when there is none of that name.
    pub(crate) fn forget_lost(&self, name: &str) -> bool {
        let mut lost = self.lost.lock().unwrap_or_else(|p| p.into_inner());
        let n = lost.len();
        lost.retain(|(_, i)| i.name != name);
        lost.len() < n
    }

    /// An agent's session whose tunnel could not be opened: kept for the sessions panel when it is a forward of the core's
    /// own that failed. A wrong request, the person's own refusal or stop, and an SSH tunnel (whose questions the person
    /// saw) are not. Returns the failure for the agent.
    pub(crate) fn tunnel_failed(&self, name: &str, url: &str, purpose: &str, placement: Placement, through: &WebThrough, mut f: Fail) -> Fail {
        let finer = f.data.get(FAILURE_CODE).cloned();
        f = without_code(f);
        let Some((kind, via, remote)) = through.core_forward() else { return f };
        if f.code == code::USAGE || matches!(f.kind, "outside_workspace" | "timed_out" | "no_operator_window" | "cancelled") {
            return f;
        }
        let code = finer.as_ref().and_then(Value::as_str).unwrap_or(f.kind).to_string();
        self.keep_lost(SessionInfo {
            name: name.to_string(),
            id: 0,
            key: String::new(),
            purpose: partnerit_secrets::redact(purpose).text,
            origin: origin_of(url).unwrap_or_default(),
            url: partnerit_secrets::redact(&origin_and_path(url)).text,
            title: String::new(),
            tabs: 0,
            state: "ENDED",
            holder: None,
            idle_secs: 0,
            created_ms: now_ms(),
            paused_by: None,
            paused_since_ms: None,
            view: self.settings.viewport,
            placement: placement.as_str(),
            person: None,
            tunnel: Some(TunnelInfo {
                kind,
                via: way_text(via),
                remote: way_text(&remote),
                local: String::new(),
                restarts: None,
                end: Some(TunnelEnd { failed: true, code, cause: None, at_ms: now_ms() }),
            }),
        });
        self.bump();
        f
    }

    /// The session of an open is listed now. When the person stopped it meanwhile (its browser was starting), it ends.
    pub(crate) async fn unless_stopped(&self, opening: Option<OpeningGuard>, s: &Arc<Session>, opener: &Opener<'_>) -> Result<(), Fail> {
        if opening.is_some_and(|g| *g.opening.stop.borrow()) {
            self.end_session(s, partnerit_web::EndReason::ClientDisconnect).await;
            return Err(stopped(opener));
        }
        Ok(())
    }

    /// Asks the person about an agent's tunnel that ends elsewhere than the address says: from then on the address stands for
    /// that end, in the questions for a password too. No page is opened before the yes, which counts for this address and this
    /// end until the core ends.
    ///
    /// Not asked: the person's own session, and a tunnel to the address's own host and port or to the machine or service whose
    /// internal name the address is ([`WebThrough::named_by`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn confirm_end(&self, who: &ConversationId, url: &str, origin: &str, name: &str, purpose: &str, through: &WebThrough, opening: Option<&OpeningGuard>) -> Result<(), Fail> {
        // An address or a destination that cannot be read is refused by the opener.
        let Some((host, port)) = url_authority(url) else { return Ok(()) };
        let Some(end) = through.end(&host, port) else { return Ok(()) };
        let pair = crate::certs::key(origin, Some(&end));
        if through.named_by(&host, port) || self.confirmed_ends.lock().unwrap_or_else(|p| p.into_inner()).contains(&pair) {
            return Ok(());
        }
        let label = end.label();
        let q = OriginQuestion {
            session: name.to_string(),
            conversation: Some(who.clone()),
            purpose: purpose.to_string(),
            url: origin_and_path(url),
            origin: origin.to_string(),
            top_level: true,
            frame: String::new(),
            cause: Some("api".into()),
            redirect: false,
            tunnel: Some(end),
            before_opening: true,
        };
        let mut stop = opening.map(|g| g.opening.stop.subscribe());
        let stops = async {
            match &mut stop {
                Some(s) => drop(s.wait_for(|s| *s).await),
                None => std::future::pending().await,
            }
        };
        let answer = tokio::select! {
            a = self.ask(self.responder.origin(q)) => a,
            _ = stops => return Err(stopped(&Opener::Agent(who))),
        };
        let (allow, by) = match answer {
            Some(OriginAnswer::Allow) => (true, "user"),
            Some(OriginAnswer::Refuse) if self.no_operator() => (false, NO_OPERATOR_WINDOW),
            Some(OriginAnswer::Refuse) => (false, "user"),
            None => (false, "timeout"),
        };
        let ctx = partnerit_audit::Context { user_id: self.settings.user_id.clone(), conversation: Some(who.clone()), ..Default::default() };
        let kind = if allow { "web_origin_allowed" } else { "web_origin_refused" };
        record_with(&self.audit, &ctx, name, kind, json!({"origin": origin, "by": by, "cause": "tunnel", "top_level": true, "tunnel": label}));
        if allow {
            self.confirmed_ends.lock().unwrap_or_else(|p| p.into_inner()).insert(pair);
            return Ok(());
        }
        Err(match by {
            NO_OPERATOR_WINDOW => Fail::new(code::BLOCKED, NO_OPERATOR_WINDOW, refusal_text(&format!("{origin} through {label} needs the user's permission, because the address does not say where the tunnel ends. The page was not opened."))).with(operator::FIELD, json!("none")),
            "timeout" => Fail::new(code::TIMEOUT, "timed_out", format!("The page was not opened: the address does not say where the tunnel ends, so the user was asked whether {origin} may be opened through {label}, and did not answer in time. Ask the user when they are there.")),
            _ => Fail::new(code::BLOCKED, "origin_refused", format!("The page was not opened: the user refused to open {origin} through {label}. Do not try to reach it another way; tell the user what you need.")),
        })
    }

    /// Opens the tunnel of `through` for the page `url` of the session `name`. The person's Disconnect of `opening` ends the
    /// wait; a forward of the core's own ends with the dropped call, `ssh` with its attempt.
    pub(crate) async fn open_tunnel(&self, opener: &Opener<'_>, url: &str, name: &str, through: &WebThrough, opening: Option<&OpeningGuard>) -> Result<Arc<SessionTunnel>, Fail> {
        let attempt = match opener {
            Opener::Agent(_) => Attempt::new(|_| {}),
            Opener::Person(p) => p.attempt.clone(),
        };
        let open = async {
            match through {
                WebThrough::Ssh(v) => self.open_ssh_tunnel(opener, url, name, v, &attempt).await,
                WebThrough::Kubernetes(k) => self.open_kube_tunnel(opener, url, name, k).await,
                WebThrough::AwsSsm(s) => self.open_ssm_tunnel(opener, url, name, s).await,
                WebThrough::GcpIap(i) => self.open_iap_tunnel(opener, url, name, i).await,
                WebThrough::AzureBastion(b) => self.open_bastion_tunnel(opener, url, name, b).await,
            }
        };
        let Some(g) = opening else { return open.await };
        let mut stop = g.opening.stop.subscribe();
        tokio::select! {
            r = open => r,
            _ = stop.wait_for(|s| *s) => {
                // Ends `ssh` and takes its question off the person's screen.
                if matches!(through, WebThrough::Ssh(_)) {
                    attempt.cancel();
                }
                Err(stopped(opener))
            }
        }
    }

    /// The Azure Bastion tunnel of `azure_bastion` for the page `url` (job-jh8v): only the URL's own `host:port` goes to
    /// it, so the browser keeps the panel's real name (the VM's private DNS name) for TLS, `Host` and cookies.
    async fn open_bastion_tunnel(&self, opener: &Opener<'_>, url: &str, name: &str, bastion: &WebBastion) -> Result<Arc<SessionTunnel>, Fail> {
        let tunnels = self.bastion_tunnels.get().ok_or_else(|| {
            Fail::new(code::NOT_AVAILABLE, "no_tunnel", "Azure Bastion tunnels are not available in this application (no knowledge layer or no Azure setup on this core), so `azure_bastion` cannot be used. Nothing was opened. Tell the user; do not run az network bastion tunnel yourself.")
        })?;
        let (url_host, url_port) = url_authority(url).ok_or_else(|| Fail::usage(format!("`url` '{}' names no host and port to forward. Nothing was opened. Give the full address.", shown(&origin_and_path(url)))))?;
        let opened = match opener {
            Opener::Agent(who) => tunnels.open(who, bastion, name).await,
            Opener::Person(p) => tunnels.open_for_person(bastion, name, &p.attempt).await,
        };
        let t: Arc<dyn Tunnel> = match opened {
            Ok(t) => Arc::from(t),
            Err(f) => {
                let message = format!("The web page {} was not opened: the Azure Bastion tunnel to {} failed.\n{}", origin_and_path(url), bastion.remote(), f.message);
                return Err(Fail { message, ..f });
            }
        };
        Ok(SessionTunnel::new(t, url_host, url_port))
    }

    /// The IAP TCP forward of `gcp_iap` for the page `url` (job-3ie8): only the URL's own `host:port` goes to it, so the
    /// browser keeps the panel's real name (an internal DNS name of the instance) for TLS, `Host` and cookies.
    async fn open_iap_tunnel(&self, opener: &Opener<'_>, url: &str, name: &str, iap: &WebIap) -> Result<Arc<SessionTunnel>, Fail> {
        let tunnels = self.iap_tunnels.get().ok_or_else(|| {
            Fail::new(code::NOT_AVAILABLE, "no_tunnel", "IAP TCP forwards are not available in this application (no knowledge layer or no Google Cloud setup on this core), so `gcp_iap` cannot be used. Nothing was opened. Tell the user; do not run gcloud compute start-iap-tunnel yourself.")
        })?;
        let (url_host, url_port) = url_authority(url).ok_or_else(|| Fail::usage(format!("`url` '{}' names no host and port to forward. Nothing was opened. Give the full address.", shown(&origin_and_path(url)))))?;
        let opened = match opener {
            Opener::Agent(who) => tunnels.open(who, iap, name).await,
            Opener::Person(p) => tunnels.open_for_person(iap, name, &p.attempt).await,
        };
        let t: Arc<dyn Tunnel> = match opened {
            Ok(t) => Arc::from(t),
            Err(f) => {
                let message = format!("The web page {} was not opened: the IAP TCP forward to {} failed.\n{}", origin_and_path(url), iap.remote(), f.message);
                return Err(Fail { message, ..f });
            }
        };
        Ok(SessionTunnel::new(t, url_host, url_port))
    }

    /// The Session Manager port forward of `aws_ssm` for the page `url` (job-m9st): only the URL's own `host:port` goes to
    /// it, so the browser keeps the panel's real name (an internal load balancer's or the instance's private DNS name) for
    /// TLS, `Host` and cookies.
    async fn open_ssm_tunnel(&self, opener: &Opener<'_>, url: &str, name: &str, ssm: &WebSsm) -> Result<Arc<SessionTunnel>, Fail> {
        let tunnels = self.ssm_tunnels.get().ok_or_else(|| {
            Fail::new(code::NOT_AVAILABLE, "no_tunnel", "Session Manager port forwards are not available in this application (no knowledge layer or no AWS setup on this core), so `aws_ssm` cannot be used. Nothing was opened. Tell the user; do not run aws ssm start-session yourself.")
        })?;
        let (url_host, url_port) = url_authority(url).ok_or_else(|| Fail::usage(format!("`url` '{}' names no host and port to forward. Nothing was opened. Give the full address.", shown(&origin_and_path(url)))))?;
        let opened = match opener {
            Opener::Agent(who) => tunnels.open(who, ssm, name).await,
            Opener::Person(p) => tunnels.open_for_person(ssm, name, &p.attempt).await,
        };
        let t: Arc<dyn Tunnel> = match opened {
            Ok(t) => Arc::from(t),
            Err(f) => {
                let message = format!("The web page {} was not opened: the Session Manager port forward to {} failed.\n{}", origin_and_path(url), ssm.remote(), f.message);
                return Err(Fail { message, ..f });
            }
        };
        Ok(SessionTunnel::new(t, url_host, url_port))
    }

    /// The `kubectl port-forward` of `kubernetes` for the page `url`: only the URL's own `host:port` goes to it, so the
    /// browser keeps the name the agent gave (an ingress host or the service's DNS name) for TLS, `Host` and cookies.
    async fn open_kube_tunnel(&self, opener: &Opener<'_>, url: &str, name: &str, kube: &WebKube) -> Result<Arc<SessionTunnel>, Fail> {
        let tunnels = self.kube_tunnels.get().ok_or_else(|| {
            Fail::new(code::NOT_AVAILABLE, "no_tunnel", "Kubernetes port-forwards are not available in this application (no knowledge layer or no kubectl on this core), so `kubernetes` cannot be used. Nothing was opened. Tell the user; do not run kubectl port-forward yourself.")
        })?;
        let (url_host, url_port) = url_authority(url).ok_or_else(|| Fail::usage(format!("`url` '{}' names no host and port to forward. Nothing was opened. Give the full address.", shown(&origin_and_path(url)))))?;
        let opened = match opener {
            Opener::Agent(who) => tunnels.open(who, kube, name).await,
            Opener::Person(p) => tunnels.open_for_person(kube, name, &p.attempt).await,
        };
        let t: Arc<dyn Tunnel> = match opened {
            Ok(t) => Arc::from(t),
            Err(f) => {
                let message = format!("The web page {} was not opened: the kubectl port-forward to {} failed.\n{}", origin_and_path(url), kube.remote(), f.message);
                return Err(Fail { message, ..f });
            }
        };
        Ok(SessionTunnel::new(t, url_host, url_port))
    }

    /// Opens the SSH tunnel of `via` for the page `url` of the session `name`: to `via.to`, or the URL's own host and port,
    /// as the SSH host sees it. The SSH questions (host key, password) go to the window; nothing of them reaches the
    /// caller.
    async fn open_ssh_tunnel(&self, opener: &Opener<'_>, url: &str, name: &str, via: &WebVia, attempt: &Attempt) -> Result<Arc<SessionTunnel>, Fail> {
        let tunnels = self.tunnels.get().ok_or_else(|| {
            Fail::new(code::NOT_AVAILABLE, "no_tunnel", "SSH tunnels are not available in this application, so `via` cannot be used. Nothing was opened. Tell the user; do not look for another route to the panel.")
        })?;
        let (url_host, url_port) = url_authority(url).ok_or_else(|| Fail::usage(format!("`url` '{}' names no host and port to tunnel to. Nothing was opened. Give the full address.", shown(&origin_and_path(url)))))?;
        let (remote_host, remote_port) = forward_destination(via.to.as_deref(), &url_host, url_port).map_err(|why| {
            Fail::usage(format!(
                "`via.to` is '{}', which is not a host and port the SSH host can connect to: {why}. Nothing was opened. Give host[:port] as the SSH host sees the panel (for example localhost:8443), or leave `via.to` out to use the URL's own host and port.",
                shown(via.to.as_deref().unwrap_or_default())
            ))
        })?;
        // In a task of its own: `ssh` runs in the core's terminal layer and does not end with a dropped call. The person's Disconnect
        // cancels the attempt; when this call is dropped otherwise (the agent's call ended), the tunnel is closed as soon as it
        // is there.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let who = match opener {
            Opener::Agent(who) => Some((*who).clone()),
            Opener::Person(_) => None,
        };
        let attempt = attempt.clone();
        let (tunnels, target, port, name) = (tunnels.clone(), via.target.clone(), via.port, name.to_string());
        tokio::spawn(async move {
            let opened = match &who {
                Some(who) => tunnels.open(who, &target, port, &remote_host, remote_port, &name, &attempt).await,
                None => tunnels.open_for_person(&target, port, &remote_host, remote_port, &name, &attempt).await,
            };
            // A tunnel nobody takes is dropped here or in the channel, and closes with that.
            let _ = tx.send(opened.map(|t| SessionTunnel::new(Arc::from(t), url_host, url_port)));
        });
        match rx.await {
            Ok(Ok(t)) => Ok(t),
            Ok(Err(f)) => {
                let message = format!("The web page {} was not opened: the SSH tunnel through {} failed.\n{}", origin_and_path(url), via.label(), f.message);
                Err(Fail { message, ..f })
            }
            Err(_) => Err(Fail::new(code::BUSY, "tunnel_failed", "The SSH tunnel could not be opened: the attempt ended before it was there. Nothing was opened. Tell the user.")),
        }
    }

    /// Starts the core's session proxy of a tunnelled session and returns the browser's switches for it, and the check whose
    /// pages the proxy answers: the browser's start runs it.
    pub(crate) async fn core_proxy(&self, t: &SessionTunnel) -> Result<(Vec<String>, Arc<ProxyCheck>), Fail> {
        let fail = |e: std::io::Error| Fail::new(code::BUSY, "launch_failed", format!("The browser's proxy for the tunnel could not be started: {e}. Tell the user what failed."));
        let credential = Arc::new(Credential::random().map_err(fail)?);
        let check = ProxyCheck::start().await.map_err(fail)?;
        let proxy = LocalProxy::start_checked(credential.clone(), proxy_opener(t.routes.clone(), self.me.clone(), t.session.clone()), Some(check.clone())).await.map_err(fail)?;
        let port = proxy.port();
        let _ = t.credential.set(credential);
        *t.proxy.lock().unwrap_or_else(|p| p.into_inner()) = Some(proxy);
        // Loopback goes through the proxy too: `https://localhost:8006/` behind a tunnel is the SSH host's, not the core's.
        Ok((partnerit_web::proxied::local_switches(port), check))
    }

    /// Answers the browser's challenge from the session's own proxy with its credential. False when this is not that
    /// challenge (the person is asked then, as before).
    pub(crate) fn answer_proxy(&self, s: &Session, a: &partnerit_web::AuthRequest) -> bool {
        if !a.proxy {
            return false;
        }
        let Some(c) = s.tunnel.as_ref().and_then(|t| t.credential.get().cloned()) else { return false };
        s.web.answer_auth(a.id, partnerit_web::AuthAnswer::Provide { username: c.username.clone(), password: c.password.clone() }).is_ok()
    }

    /// Where a connection of a local session's browser to its tunnelled `host:port` goes; `None` for any other.
    pub(crate) fn tunnel_route(s: &Session, host: &str, port: u16) -> Option<RelayTarget> {
        s.tunnel.as_ref()?.routes.find(host, port).cloned().map(RelayTarget::Tunnel)
    }

    /// Waits for the end of the session's browser, or of its tunnel: a tunnel that ends on its own ends the session, with
    /// the tunnel's end as the reason. Returns why the session ended.
    pub(crate) async fn wait_session_end(s: &Session) -> partnerit_web::EndReason {
        let Some(t) = s.tunnel.clone() else { return s.web.wait_ended().await };
        tokio::select! {
            r = s.web.wait_ended() => r,
            why = t.tunnel.wait_ended() => {
                let what = match t.tunnel.kind() {
                    "kubernetes" => "the kubectl port-forward",
                    "aws_ssm" => "the Session Manager port forward",
                    "gcp_iap" => "the IAP TCP forward",
                    "azure_bastion" => "the Azure Bastion tunnel",
                    _ => "the SSH tunnel",
                };
                // An end that began already ends its tunnel too, and gives the reason.
                if !s.ending.load(Ordering::SeqCst) && s.web.end_reason().is_none() {
                    let _ = s.last_page.set(s.page(&s.current_tab()));
                    let (code, cause) = t.tunnel.end_code();
                    let _ = s.tunnel_end.set(TunnelEnd { failed: false, code: code.into(), cause, at_ms: now_ms() });
                    // The window's words for `tunnel_closed` name the SSH tunnel.
                    let code = if what == "the SSH tunnel" { "tunnel_closed" } else { "forward_closed" };
                    let _ = s.web.close_as(partnerit_web::EndReason::Application { code, text: format!("{what} ended: {why}") }).await;
                }
                s.web.wait_ended().await
            }
        }
    }

    /// Closes the session's tunnel, if any.
    pub(crate) async fn close_tunnel(s: &Session, reason: &str) {
        if let Some(t) = &s.tunnel {
            t.close(reason).await;
        }
    }
}

#[cfg(test)]
#[path = "tunnelled_tests.rs"]
mod tests;
