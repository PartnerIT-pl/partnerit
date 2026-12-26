//! The SSH tunnel of `tmux_vnc_connect`'s `via`: an interface the manager uses, implemented by `partnerit-ssh`'s
//! `SshManager::open_forward` on Unix. The VNC tools do not start `ssh` themselves: the forward is started by the SSH
//! layer exactly as `tmux_ssh_connect` starts `ssh` (a visible terminal, the password window, the host-key evidence).

use partnerit_tool_common::attempt::Attempt;
use partnerit_desktop_tools::Fail;
use partnerit_identity::ConversationId;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where a tunnel's local end is (job-rrg.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEnd {
    /// A Unix stream socket in the application's private directory (Unix): only this user can reach it.
    Unix(PathBuf),
    /// A TCP port on 127.0.0.1 (Windows, whose `ssh` does not forward to Unix sockets).
    Tcp(u16),
}

impl fmt::Display for TunnelEnd {
    /// The socket's path, or `127.0.0.1:<port>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelEnd::Unix(p) => write!(f, "{}", p.display()),
            TunnelEnd::Tcp(port) => write!(f, "127.0.0.1:{port}"),
        }
    }
}

/// Opens tunnels.
pub trait Tunnels: Send + Sync {
    /// A local forward through `ssh_target` (`account@host`, port `ssh_port` or 22) to `remote_host:remote_port` as
    /// seen from the SSH host. `name` names it (the VNC session's name).
    fn open<'a>(&'a self, who: &'a ConversationId, ssh_target: &'a str, ssh_port: Option<i64>, remote_host: &'a str, remote_port: u16, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>>;

    /// [`Tunnels::open`] in the person's name (the tunnel of the person's own VNC session, job-w646.5): its records and
    /// its password window name no conversation, and the person's cancel of `attempt` ends it. Refused where the opener has no such variant.
    fn open_for_person<'a>(&'a self, _ssh_target: &'a str, _ssh_port: Option<i64>, _remote_host: &'a str, _remote_port: u16, _name: &'a str, _attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async { Err(Fail::new(partnerit_desktop_tools::code::NOT_AVAILABLE, "no_tunnel", "SSH tunnels in the person's name are not available here.")) })
    }
}

/// What a session's tunnel connects, for a reader outside the VNC tools (see `VncSession::tunnel_view`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelView {
    /// `account@host:port` of the SSH end.
    pub ssh_target: String,
    /// The VNC server's `host:port` as the SSH host sees it.
    pub remote: String,
    /// The host-key fingerprints `ssh` accepted, as printed (`SHA256:<digest> (<algorithm>)`).
    pub host_fingerprints: Vec<String>,
}

/// One open tunnel.
pub trait Tunnel: Send + Sync {
    /// The local end the VNC client connects to.
    fn local_end(&self) -> TunnelEnd;
    /// `account@host:port` of the SSH end.
    fn ssh_target(&self) -> String;
    /// `host:port` as seen from the SSH host.
    fn remote(&self) -> String;
    /// The host-key fingerprints `ssh` accepted.
    fn host_fingerprints(&self) -> Vec<String>;
    /// Why it ended, once it has.
    fn ended(&self) -> Option<String>;
    fn wait_ended(&self) -> BoxFuture<'_, String>;
    fn close<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, ()>;
}

#[cfg(unix)]
mod ssh {
    use super::*;
    use partnerit_ssh::{Forward, LocalEnd, SshManager, Target};
    use serde_json::Value;

    fn fail(f: partnerit_ssh::Fail) -> Fail {
        Fail { code: f.code, kind: f.kind, message: f.message, data: if f.data.is_object() { f.data } else { Value::Null }, pending: f.pending }
    }

    impl Tunnels for SshManager {
        fn open<'a>(&'a self, who: &'a ConversationId, ssh_target: &'a str, ssh_port: Option<i64>, remote_host: &'a str, remote_port: u16, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
            Box::pin(async move {
                let target = Target::parse(ssh_target, ssh_port).map_err(fail)?;
                let f = self.open_forward(who, target, remote_host, remote_port, name, &Attempt::default()).await.map_err(fail)?;
                Ok(Box::new(f) as Box<dyn Tunnel>)
            })
        }

        fn open_for_person<'a>(&'a self, ssh_target: &'a str, ssh_port: Option<i64>, remote_host: &'a str, remote_port: u16, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
            Box::pin(async move {
                let target = Target::parse(ssh_target, ssh_port).map_err(fail)?;
                let f = self.open_forward_for_person(target, remote_host, remote_port, name, attempt).await.map_err(fail)?;
                Ok(Box::new(f) as Box<dyn Tunnel>)
            })
        }
    }

    impl Tunnel for Forward {
        fn local_end(&self) -> TunnelEnd {
            match Forward::local_end(self) {
                LocalEnd::Unix(p) => TunnelEnd::Unix(p.clone()),
                LocalEnd::Tcp(port) => TunnelEnd::Tcp(*port),
            }
        }
        fn ssh_target(&self) -> String {
            self.target().label()
        }
        fn remote(&self) -> String {
            Forward::remote(self)
        }
        fn host_fingerprints(&self) -> Vec<String> {
            Forward::host_fingerprints(self).to_vec()
        }
        fn ended(&self) -> Option<String> {
            Forward::ended(self)
        }
        fn wait_ended(&self) -> BoxFuture<'_, String> {
            Box::pin(Forward::wait_ended(self))
        }
        fn close<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, ()> {
            Box::pin(Forward::close(self, reason))
        }
    }
}
