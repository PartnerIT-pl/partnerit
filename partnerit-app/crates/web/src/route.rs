//! Tunnelled origins (job-vygv): a web panel reachable only through a tunnel keeps its real name. The browser loads the
//! URL the agent or the person gave, so TLS (the server name, the certificate decision), virtual hosts, cookies and the
//! audit see the panel's own host name, while the TCP connection to that one `host:port` goes to the tunnel's local
//! end. Every other host is reached as before.
//!
//! The map is consulted in three places: the core's session proxy (`crate::proxy`, the core's own browser), the relay
//! of the local-browser mode (`partnerit-web-tools`, the core opens the connections of the window's browser), and this
//! crate's own TLS connection that reads a certificate for the person's question ([`crate::tls`]).
//!
//! The local end is whatever the tunnel offers: a Unix socket in the application's private directory (an SSH forward
//! on Unix, `partnerit-ssh`) or a port on 127.0.0.1 (an SSH forward on Windows, and a `kubectl port-forward` run by the
//! core, job-kps7). A route says nothing about how the tunnel was made. A port of 127.0.0.1 can be taken by another
//! account of this computer while the tunnel's program is not (yet) listening, so every connection to one goes through
//! [`connect_tcp`] or [`LocalEnd::connect_blocking`], which refuse another account's listener before anything is sent
//! (job-2hcv, `partnerit-local-owner`). A Unix socket is in a directory only this account may open.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Connects to a [`LocalEnd::Tcp`] port. `PermissionDenied` when another account of this computer listens there.
pub use partnerit_local_owner::connect as connect_tcp;

/// Where a tunnel's local end is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalEnd {
    /// A Unix stream socket (only this user can reach it).
    Unix(PathBuf),
    /// A TCP port on 127.0.0.1.
    Tcp(u16),
}

impl fmt::Display for LocalEnd {
    /// The socket's path, or `127.0.0.1:<port>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocalEnd::Unix(p) => write!(f, "{}", p.display()),
            LocalEnd::Tcp(port) => write!(f, "127.0.0.1:{port}"),
        }
    }
}

impl LocalEnd {
    /// A blocking connection to the local end (for [`crate::tls`]), with read and write timeouts.
    pub fn connect_blocking(&self, timeout: Duration) -> std::io::Result<Box<dyn ReadWrite>> {
        match self {
            #[cfg(unix)]
            LocalEnd::Unix(p) => {
                let s = std::os::unix::net::UnixStream::connect(p)?;
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
                Ok(Box::new(s))
            }
            #[cfg(not(unix))]
            LocalEnd::Unix(_) => Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "a Unix socket on a system without Unix sockets")),
            LocalEnd::Tcp(port) => {
                let s = partnerit_local_owner::connect_blocking(*port, timeout)?;
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
                Ok(Box::new(s))
            }
        }
    }
}

/// A blocking stream (a Unix socket or a TCP connection).
pub trait ReadWrite: std::io::Read + std::io::Write + Send {
    /// How long the next read or write may wait.
    fn wait_at_most(&self, time: Duration) -> std::io::Result<()>;
}

impl ReadWrite for std::net::TcpStream {
    fn wait_at_most(&self, time: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(time)).and_then(|()| self.set_write_timeout(Some(time)))
    }
}

#[cfg(unix)]
impl ReadWrite for std::os::unix::net::UnixStream {
    fn wait_at_most(&self, time: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(time)).and_then(|()| self.set_write_timeout(Some(time)))
    }
}

/// One tunnelled `host:port`: the host as the URL names it (lower case, an IPv6 literal without brackets), the port
/// the URL implies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub host: String,
    pub port: u16,
    pub end: LocalEnd,
}

/// The tunnelled origins of one session. Cheap to clone; empty for a session without a tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routes(Arc<Vec<Route>>);

impl Routes {
    pub fn new(routes: Vec<Route>) -> Routes {
        Routes(Arc::new(routes))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Route> {
        self.0.iter()
    }

    /// The local end for exactly this `host:port` (a host differing only in case or a final dot is the same host;
    /// another port of the same host is not tunnelled).
    pub fn find(&self, host: &str, port: u16) -> Option<&LocalEnd> {
        let host = normal_host(host);
        self.0.iter().find(|r| r.port == port && r.host == host).map(|r| &r.end)
    }
}

/// A host as routes compare it: lower case, no brackets, no final dot.
pub fn normal_host(host: &str) -> String {
    host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase()
}

/// The host and port an `http` or `https` URL or origin connects to (80 and 443 by default); `None` for any other
/// scheme or an unreadable authority.
pub fn url_authority(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default = match scheme.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let auth = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let auth = auth.rsplit_once('@').map_or(auth, |(_, a)| a);
    let (host, port) = if let Some(v6) = auth.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if tail.is_empty() => default,
            None => return None,
        };
        (h, port)
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (auth, default),
        }
    };
    let host = normal_host(host);
    (!host.is_empty() && port > 0).then_some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities_of_urls() {
        assert_eq!(url_authority("https://Panel.Internal.Example.test/login?x=1"), Some(("panel.internal.example.test".into(), 443)));
        assert_eq!(url_authority("http://panel.internal.example.test"), Some(("panel.internal.example.test".into(), 80)));
        assert_eq!(url_authority("https://pve.example.test:8006/#v1"), Some(("pve.example.test".into(), 8006)));
        assert_eq!(url_authority("https://[fd00::5]:8443/"), Some(("fd00::5".into(), 8443)));
        assert_eq!(url_authority("https://[fd00::5]/"), Some(("fd00::5".into(), 443)));
        assert_eq!(url_authority("ftp://a.test/"), None);
        assert_eq!(url_authority("https://a.test:x/"), None);
        assert_eq!(url_authority("https:///"), None);
    }

    #[test]
    fn only_the_exact_host_and_port_is_routed() {
        let r = Routes::new(vec![Route { host: "panel.internal.example.test".into(), port: 443, end: LocalEnd::Tcp(4000) }]);
        assert_eq!(r.find("PANEL.internal.example.test.", 443), Some(&LocalEnd::Tcp(4000)));
        assert_eq!(r.find("panel.internal.example.test", 80), None, "another port of the same host is not tunnelled");
        assert_eq!(r.find("other.example.test", 443), None);
        assert!(Routes::default().find("panel.internal.example.test", 443).is_none());
        assert_eq!(LocalEnd::Tcp(4000).to_string(), "127.0.0.1:4000");
    }
}
