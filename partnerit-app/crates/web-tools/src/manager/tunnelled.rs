//! The manager's side of a web session that reaches its panel through an SSH tunnel (job-vygv; `tmux_web_open`'s and
//! `user_web_open`'s `via`).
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
use crate::tunnel::{forward_destination, Tunnel, Tunnels, WebVia};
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
}

impl SessionTunnel {
    /// Ends the proxy and the tunnel (safe to call twice: the tunnel records its end once).
    pub(crate) async fn close(&self, reason: &str) {
        drop(self.proxy.lock().unwrap_or_else(|p| p.into_inner()).take());
        self.tunnel.close(reason).await;
    }

    /// What the agent's results say about it.
    pub(crate) fn json(&self) -> Value {
        let tunnelled: Vec<String> = self.routes.iter().map(|r| if r.host.contains(':') { format!("[{}]:{}", r.host, r.port) } else { format!("{}:{}", r.host, r.port) }).collect();
        json!({"kind": self.tunnel.kind(), "via": self.tunnel.through(), "remote": self.tunnel.remote(), "tunnelled": tunnelled})
    }
}

/// What a session's tunnel connects, for a reader outside the web tools (the knowledge base, the workspace gate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelView {
    /// `ssh` (`kubernetes` once job-kps7 adds it).
    pub kind: &'static str,
    /// `account@host:port` of the SSH end.
    pub through: String,
    /// The panel's `host:port` as the SSH host sees it.
    pub remote: String,
    /// The host-key fingerprints `ssh` accepted, as printed (`SHA256:<digest> (<algorithm>)`).
    pub host_fingerprints: Vec<String>,
}

/// A session's tunnel as the sessions panel lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub kind: &'static str,
    /// `account@host:port` of the SSH end.
    pub via: String,
    /// The panel's `host:port` as the SSH host sees it.
    pub remote: String,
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

/// Connects to a local end.
async fn connect_end(end: &LocalEnd) -> std::io::Result<Box<dyn Upstream>> {
    match end {
        #[cfg(unix)]
        LocalEnd::Unix(p) => Ok(Box::new(tokio::net::UnixStream::connect(p).await?)),
        #[cfg(not(unix))]
        LocalEnd::Unix(_) => Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "a Unix socket on a system without Unix sockets")),
        LocalEnd::Tcp(port) => {
            let s = tokio::net::TcpStream::connect(("127.0.0.1", *port)).await?;
            let _ = s.set_nodelay(true);
            Ok(Box::new(s))
        }
    }
}

/// The core proxy's opener: the tunnelled `host:port` to the tunnel's local end, any other straight to its host.
fn proxy_opener(routes: Routes) -> ProxyOpener {
    Arc::new(move |host: String, port: u16| {
        let routes = routes.clone();
        Box::pin(async move {
            let opened = match routes.find(&host, port).cloned() {
                Some(end) => tokio::time::timeout(CONNECT_LIMIT, connect_end(&end)).await,
                None => tokio::time::timeout(CONNECT_LIMIT, async {
                    let s = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
                    let _ = s.set_nodelay(true);
                    Ok(Box::new(s) as Box<dyn Upstream>)
                })
                .await,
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
        self.tunnel.as_ref().map(|t| TunnelView { kind: t.tunnel.kind(), through: t.tunnel.through(), remote: t.tunnel.remote(), host_fingerprints: t.tunnel.host_fingerprints() })
    }

    pub(crate) fn tunnel_info(&self) -> Option<TunnelInfo> {
        self.tunnel.as_ref().map(|t| TunnelInfo { kind: t.tunnel.kind(), via: t.tunnel.through(), remote: t.tunnel.remote() })
    }
}

impl WebManager {
    /// Connects the SSH layer that opens the tunnels of `via` (the application passes its `SshManager`). Without it
    /// `via` is refused.
    pub fn set_tunnels(&self, tunnels: Arc<dyn Tunnels>) -> bool {
        self.tunnels.set(tunnels).is_ok()
    }

    /// Opens the tunnel of `via` for the page `url` of the session `name`: to `via.to`, or the URL's own host and port,
    /// as the SSH host sees it. The SSH questions (host key, password) go to the window; nothing of them reaches the
    /// caller.
    pub(crate) async fn open_tunnel(&self, opener: &Opener<'_>, url: &str, name: &str, via: &WebVia) -> Result<Arc<SessionTunnel>, Fail> {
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
        let opened = match opener {
            Opener::Agent(who) => tunnels.open(who, &via.target, via.port, &remote_host, remote_port, name).await,
            Opener::Person(p) => tunnels.open_for_person(&via.target, via.port, &remote_host, remote_port, name, &p.attempt).await,
        };
        let t: Arc<dyn Tunnel> = match opened {
            Ok(t) => Arc::from(t),
            Err(f) => {
                let message = format!("The web page {} was not opened: the SSH tunnel through {} failed.\n{}", origin_and_path(url), via.label(), f.message);
                return Err(Fail { message, ..f });
            }
        };
        let routes = Routes::new(vec![Route { host: url_host, port: url_port, end: t.local_end() }]);
        Ok(Arc::new(SessionTunnel { tunnel: t, routes, proxy: Mutex::new(None), credential: OnceLock::new() }))
    }

    /// Starts the core's session proxy of a tunnelled session and returns the browser's switches for it.
    pub(crate) async fn core_proxy(&self, t: &SessionTunnel) -> Result<Vec<String>, Fail> {
        let fail = |e: std::io::Error| Fail::new(code::BUSY, "launch_failed", format!("The browser's proxy for the tunnel could not be started: {e}. Tell the user what failed."));
        let credential = Arc::new(Credential::random().map_err(fail)?);
        let proxy = LocalProxy::start(credential.clone(), proxy_opener(t.routes.clone())).await.map_err(fail)?;
        let port = proxy.port();
        let _ = t.credential.set(credential);
        *t.proxy.lock().unwrap_or_else(|p| p.into_inner()) = Some(proxy);
        Ok(vec![
            format!("--proxy-server=http://127.0.0.1:{port}"),
            // Loopback through the proxy too: `https://localhost:8006/` behind a tunnel is the SSH host's, not the core's.
            "--proxy-bypass-list=<-loopback>".into(),
        ])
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
    /// the tunnel's end as the reason. Returns the browser's end.
    pub(crate) async fn wait_session_end(s: &Session) -> partnerit_web::EndReason {
        let Some(t) = s.tunnel.clone() else { return s.web.wait_ended().await };
        tokio::select! {
            r = s.web.wait_ended() => r,
            why = t.tunnel.wait_ended() => {
                s.end_note.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(|| format!("the SSH tunnel ended: {why}"));
                let _ = s.web.close().await;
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
