//! SSH tunnels for other layers of the application (added in work package 3.2, for the VNC tools: VNC is not encrypted,
//! so a remote VNC server is reached through a local forward over SSH).
//!
//! A forward is an `ssh -N -L 127.0.0.1:<free port>:<remote host>:<remote port> <account>@<host>` started exactly as
//! `tmux_ssh_connect` starts `ssh` ([`SshManager::launch_ssh`]): a visible terminal of the private core, the password,
//! host-key and other questions through the application's password window (`AskpassService`), the same options and
//! settings. It is not a session: it runs no shell and no command, no tool of this crate lists or uses it, and
//! [`SshManager::list`] does not show it (the sessions panel gets [`SshManager::forwards`] instead).
//!
//! Options added for a forward, before the usual ones (for `ssh` the first value of an option wins, so these hold
//! against the user's configuration): `-N` (no remote command), `ExitOnForwardFailure=yes` (a forward that cannot be set
//! up ends `ssh`), `ForwardAgent=no`, `ForwardX11=no`, `ControlMaster=no` and `ControlPath=none` (the forward must not
//! live in, or start, a multiplexing master that outlives this process), `PermitLocalCommand=no`, `Tunnel=no`,
//! `GatewayPorts=no` and an explicit `127.0.0.1` bind address (loopback only). No remote forward is added; forwards
//! from the user's own configuration file cannot be removed without removing this one too (`ClearAllForwardings`
//! also clears command-line forwards), which is a limit, not a setting.
//!
//! Readiness: `ssh` opens the local listener only after the login, and `-N` prints no prompt, so the forward is ready
//! when its port is listening on 127.0.0.1. On Linux that is read from `/proc/net/tcp` without connecting (a probe
//! connection would reach the remote service through the tunnel); elsewhere a TCP connection is tried.
//!
//! It ends with [`Forward::close`], at [`SshManager::end_all`], and on its own when `ssh` exits (the server or the
//! network ended the connection, or the forward failed): the terminal is removed and `ssh_forward_closed` is written
//! with the reason, once.

use super::{code, ssh_error_reason, Fail, SshManager, Target};
use crate::askpass::AskpassLaunch;
use crate::audit::{record, SessionCtx};
use partnerit_identity::ConversationId;
use partnerit_term_proto::{ModelStatus, TermSession};
use regex::Regex;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// The `-L` bind address: loopback only.
const BIND: &str = "127.0.0.1";

/// One tunnel. Clones share it.
#[derive(Clone)]
pub struct Forward(pub(crate) Arc<ForwardInner>);

pub(crate) struct ForwardInner {
    ctx: Arc<SessionCtx>,
    target: Target,
    remote_host: String,
    remote_port: u16,
    local_port: u16,
    term: TermSession,
    address: String,
    client: partnerit_core_client::Client,
    audit: Arc<partnerit_audit::Writer>,
    launch: Mutex<Option<AskpassLaunch>>,
    ended: watch::Sender<Option<String>>,
    fingerprints: Vec<String>,
    created_ms: u64,
}

/// A forward as listed for the sessions panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardInfo {
    /// The name the caller gave (the VNC session's name).
    pub name: String,
    pub id: u64,
    /// `account@host:port` of the SSH end.
    pub target: String,
    /// `127.0.0.1:<port>` on this machine.
    pub local: String,
    /// `host:port` as seen from the SSH host.
    pub remote: String,
    /// The terminal's address on the core (the window may show `ssh`'s messages).
    pub terminal: String,
    pub created_ms: u64,
}

fn tail(term: &TermSession, n: usize) -> Vec<String> {
    term.with_model(|m| {
        let (lines, _) = m.lines_from(m.oldest_line());
        let lines: Vec<String> = lines.into_iter().filter(|l| !l.trim().is_empty()).collect();
        lines[lines.len().saturating_sub(n)..].to_vec()
    })
}

/// The last `n` lines of a tunnel's terminal as they are recorded or shown: cut from its redacted text
/// ([`crate::shield::cut_tail`], job-5d5.6). [`tail`] stays raw for the reason of a failure.
fn shown_tail(term: &TermSession, ctx: &SessionCtx, sink: &crate::shield::SinkSlot, field: &str, n: usize) -> Vec<String> {
    let lines = term.with_model(super::lead_lines);
    crate::shield::cut_tail(ctx, sink, field, &lines, n)
}

fn closed(term: &TermSession) -> bool {
    term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_)))
}

fn host_spec(h: &str) -> String {
    if h.contains(':') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

/// The inodes of the sockets that listen on `127.0.0.1:<port>` (Linux).
#[cfg(target_os = "linux")]
fn listener_inodes(port: u16) -> Vec<String> {
    // `/proc/net/tcp`: `sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode ...`, the address
    // `0100007F:1F90`, the state 0A (LISTEN).
    let want = format!("0100007F:{port:04X}");
    let text = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() > 9 && f[1] == want && f[3] == "0A").then(|| f[9].to_string())
        })
        .collect()
}

/// Whether one of the listening sockets `inodes` is held by a process that was started with the argument `spec`
/// (Linux; processes of other users cannot be read and never match).
#[cfg(target_os = "linux")]
fn held_by_process_with_argument(inodes: &[String], spec: &str) -> bool {
    if inodes.is_empty() {
        return false;
    }
    let Ok(procs) = std::fs::read_dir("/proc") else { return false };
    procs.flatten().filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit())).any(|e| {
        let dir = e.path();
        let has_argument = std::fs::read(dir.join("cmdline")).is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == spec.as_bytes()));
        has_argument
            && std::fs::read_dir(dir.join("fd")).is_ok_and(|fds| {
                fds.flatten().any(|fd| std::fs::read_link(fd.path()).is_ok_and(|t| inodes.iter().any(|i| t.to_string_lossy() == format!("socket:[{i}]"))))
            })
    })
}

/// Whether the forward `spec` (the value given to `ssh -L`) listens on `127.0.0.1:<port>`.
///
/// On Linux the listening socket must belong to a process started with exactly that `-L` value. The port was free
/// when it was picked, but `ssh` binds it only after the login, which can take as long as the user needs for the
/// password window; another local program may take the port in between. Its listener must not count as the tunnel:
/// the VNC client would then talk to that program. (`ssh` itself then ends, because of `ExitOnForwardFailure`.)
/// Elsewhere only a connection is tried, so that case is not told apart there.
async fn listening(port: u16, spec: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        let spec = spec.to_string();
        tokio::task::spawn_blocking(move || held_by_process_with_argument(&listener_inodes(port), &spec)).await.unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = spec;
        matches!(tokio::time::timeout(Duration::from_millis(500), tokio::net::TcpStream::connect((BIND, port))).await, Ok(Ok(_)))
    }
}

impl Forward {
    pub fn name(&self) -> String {
        self.0.ctx.name()
    }

    pub fn local_port(&self) -> u16 {
        self.0.local_port
    }

    /// `127.0.0.1:<port>`.
    pub fn local_address(&self) -> String {
        format!("{BIND}:{}", self.0.local_port)
    }

    /// `host:port` as seen from the SSH host.
    pub fn remote(&self) -> String {
        format!("{}:{}", host_spec(&self.0.remote_host), self.0.remote_port)
    }

    pub fn target(&self) -> &Target {
        &self.0.target
    }

    /// The host-key fingerprints `ssh` accepted, as recorded (empty when they could not be read).
    pub fn host_fingerprints(&self) -> &[String] {
        &self.0.fingerprints
    }

    /// Why the forward ended, once it has.
    pub fn ended(&self) -> Option<String> {
        self.0.ended.borrow().clone()
    }

    /// Waits until the forward ends and returns why.
    pub async fn wait_ended(&self) -> String {
        let mut rx = self.0.ended.subscribe();
        loop {
            if let Some(r) = rx.borrow_and_update().clone() {
                return r;
            }
            if rx.changed().await.is_err() {
                return "the forward was dropped".into();
            }
        }
    }

    /// Ends the forward: `ssh` is ended and its terminal removed. Idempotent; the first reason is kept.
    pub async fn close(&self, reason: &str) {
        self.0.close(reason).await;
    }
}

impl ForwardInner {
    async fn close(&self, reason: &str) {
        let first = self.ended.send_if_modified(|e| {
            if e.is_some() {
                return false;
            }
            *e = Some(reason.to_string());
            true
        });
        if !first {
            return;
        }
        self.launch.lock().unwrap_or_else(|p| p.into_inner()).take();
        let _ = self.client.kill(&self.address).await;
        let _ = self.client.rm(&self.address).await;
        record(
            &self.audit,
            &self.ctx,
            "ssh_forward_closed",
            json!({"target": self.target.destination(), "port": self.target.port, "local": format!("{BIND}:{}", self.local_port), "remote": format!("{}:{}", host_spec(&self.remote_host), self.remote_port), "reason": reason}),
        );
    }
}

impl SshManager {
    /// Opens a local forward from a free port on 127.0.0.1 to `remote_host:remote_port` as seen from `target`, through
    /// `ssh` started like `tmux_ssh_connect` (see the module documentation). Waits until the forward listens (the human
    /// may be answering the password window meanwhile, up to the settings' `connect_wait`), or fails with the reason
    /// `ssh` gave. `name` names it in the password window, the terminal's labels and the audit records; `who` is the
    /// conversation that asked.
    pub async fn open_forward(&self, who: &ConversationId, target: Target, remote_host: &str, remote_port: u16, name: &str) -> Result<Forward, Fail> {
        let host_ok = Regex::new(r"^([A-Za-z0-9][A-Za-z0-9.-]*|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)$").unwrap().is_match(remote_host);
        if !host_ok || remote_host.len() > 253 {
            return Err(Fail::usage(format!("bad remote host for the tunnel: '{}' (a DNS name or an IP address, as seen from the SSH host)", super::shown(remote_host))));
        }
        if remote_port == 0 {
            return Err(Fail::usage("port out of range 1-65535: 0"));
        }
        let helper = self.askpass.helper_path();
        if !helper.is_file() {
            return Err(Fail::new(
                code::USAGE,
                "askpass_helper_missing",
                format!("The application's password helper is missing ({}), so SSH tunnels cannot be opened. Tell the user: the installation is incomplete.", helper.display()),
            ));
        }
        // A free port: the system picks one, it is released, and `ssh` binds it (with `ExitOnForwardFailure` a port
        // taken in between ends `ssh` with a clear message instead of a forward on another port).
        let local_port = std::net::TcpListener::bind((BIND, 0)).and_then(|l| l.local_addr()).map(|a| a.port()).map_err(|e| Fail::new(code::USAGE, "no_local_port", format!("no free local port for the tunnel: {e}")))?;
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ctx = Arc::new(SessionCtx::new(id, name, self.settings.user_id.clone(), &target.host));
        ctx.set_actor(who);
        let remote = format!("{}:{remote_port}", host_spec(remote_host));
        let launch = self.askpass.register(name, &format!("ssh {} port {}, tunnel to {remote}", target.destination(), target.port));
        launch.set_conversation(who.as_str());
        let mut pre: Vec<String> = vec!["-N".into()];
        for o in ["ExitOnForwardFailure=yes", "ForwardAgent=no", "ForwardX11=no", "ControlMaster=no", "ControlPath=none", "PermitLocalCommand=no", "Tunnel=no", "GatewayPorts=no"] {
            pre.push("-o".into());
            pre.push(o.into());
        }
        let forward_spec = format!("{BIND}:{local_port}:{remote}");
        pre.push("-L".into());
        pre.push(forward_spec.clone());
        let (term, address, launch) = self.launch_ssh(&ctx, &target, name, id, "ssh-forward", &pre, launch, "ssh_forward_start", "ssh_forward_failed").await?;

        enum Out {
            Ready,
            Closed,
            Cancelled,
            Timeout,
        }
        let mut cancelled = launch.watch_cancelled();
        let wait = self.settings.connect_wait;
        let start = Instant::now();
        let out = loop {
            if closed(&term) {
                break Out::Closed;
            }
            if listening(local_port, &forward_spec).await {
                break Out::Ready;
            }
            if start.elapsed() >= wait {
                break Out::Timeout;
            }
            tokio::select! {
                _ = term.wait_screen(Duration::from_millis(200), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())) => {}
                _ = cancelled.wait_for(|c| *c) => break Out::Cancelled,
            }
        };
        if !matches!(out, Out::Ready) {
            let _ = self.client.kill(&address).await;
            term.wait_screen(Duration::from_secs(5), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())).await;
            let lines = tail(&term, 6);
            let shown = shown_tail(&term, &ctx, &self.incidents, "last_lines", 6);
            drop(launch);
            let _ = self.client.rm(&address).await;
            let reason = match out {
                Out::Cancelled => "cancelled_by_user",
                Out::Timeout => "timed_out",
                _ => ssh_error_reason(&lines),
            };
            let reason = if reason == "ssh_ended" && lines.iter().any(|l| l.contains("forwarding failed") || l.contains("cannot listen")) { "forward_failed" } else { reason };
            record(&self.audit, &ctx, "ssh_forward_failed", json!({"target": target.destination(), "port": target.port, "remote": remote, "reason": reason, "last_line": shown.last()}));
            let why = match reason {
                "cancelled_by_user" => "the user cancelled the password window; ssh was ended".to_string(),
                "timed_out" => format!("the tunnel was not ready within {} s (the user may not have answered the password window); ssh was ended", wait.as_secs()),
                "host_key_changed" => "the server's host key CHANGED since the last connection (possible man-in-the-middle, or a reinstalled server). Tell the user; only they can decide and fix known_hosts".to_string(),
                "host_key_not_accepted" => "the host key was not accepted".to_string(),
                "authentication_failed" => "authentication failed (wrong password, code or key)".to_string(),
                r => r.replace('_', " "),
            };
            let (c, kind) = if matches!(out, Out::Timeout) { (code::TIMEOUT, "forward_timed_out") } else { (code::NOT_READY, "forward_failed") };
            return Err(Fail::new(
                c,
                kind,
                format!("SSH tunnel through {} (port {}) to {remote} failed: {why}. Nothing is left running.\nLast lines of ssh:\n{}", target.destination(), target.port, shown.join("\n")),
            )
            .with("reason", json!(reason)));
        }
        let fingerprints: Vec<String> = {
            let (program, options, env) = (self.settings.program.clone(), self.ssh_options(&target), self.settings.env.clone());
            let (destination, host_name, port) = (target.destination(), target.host.clone(), target.port);
            tokio::task::spawn_blocking(move || crate::evidence::read_fingerprints(&program, &options, &env, &destination, &host_name, port)).await.unwrap_or_default()
        }
        .iter()
        .map(|f| f.to_string())
        .collect();
        record(
            &self.audit,
            &ctx,
            "ssh_forward_opened",
            json!({"target": target.destination(), "port": target.port, "local": format!("{BIND}:{local_port}"), "remote": remote, "host_fingerprints": fingerprints}),
        );
        let inner = Arc::new(ForwardInner {
            ctx,
            target,
            remote_host: remote_host.to_string(),
            remote_port,
            local_port,
            term,
            address,
            client: self.client.clone(),
            audit: self.audit.clone(),
            launch: Mutex::new(Some(launch)),
            ended: watch::channel(None).0,
            fingerprints,
            created_ms: super::now_ms(),
        });
        {
            let mut all = self.forwards.lock().unwrap_or_else(|p| p.into_inner());
            all.retain(|f| f.ended.borrow().is_none());
            all.push(inner.clone());
        }
        // When `ssh` exits on its own (the server or the network ended it), the forward ends with ssh's last line.
        let w = inner.clone();
        let sink = self.incidents.clone();
        tokio::spawn(async move {
            let mut rx = w.ended.subscribe();
            let on_its_own = tokio::select! {
                _ = w.term.wait_screen(Duration::from_secs(365 * 86_400), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())) => true,
                _ = async { rx.wait_for(|e| e.is_some()).await.map(|_| ()) } => false,
            };
            if on_its_own {
                let lines = tail(&w.term, 3);
                // The reason is read from the raw lines; the quoted line is cut from the redacted text (job-5d5.6).
                let last = if lines.is_empty() { String::new() } else { shown_tail(&w.term, &w.ctx, &sink, "reason", 1).pop().unwrap_or_default() };
                let why = match ssh_error_reason(&lines) {
                    "ssh_ended" if last.is_empty() => "ssh exited".to_string(),
                    "ssh_ended" => format!("ssh exited: {last}"),
                    r => format!("ssh exited ({}): {last}", r.replace('_', " ")),
                };
                w.close(&format!("the SSH tunnel ended: {why}")).await;
            }
        });
        Ok(Forward(inner))
    }

    /// The tunnels that have not ended, for the sessions panel (they are not sessions; see the module documentation).
    pub fn forwards(&self) -> Vec<ForwardInfo> {
        let mut all = self.forwards.lock().unwrap_or_else(|p| p.into_inner());
        all.retain(|f| f.ended.borrow().is_none());
        all.iter()
            .map(|f| ForwardInfo {
                name: f.ctx.name(),
                id: f.ctx.id,
                target: f.target.label(),
                local: format!("{BIND}:{}", f.local_port),
                remote: format!("{}:{}", host_spec(&f.remote_host), f.remote_port),
                terminal: f.address.clone(),
                created_ms: f.created_ms,
            })
            .collect()
    }

    /// Ends every tunnel (part of [`SshManager::end_all`]).
    pub(crate) async fn close_forwards(&self, reason: &str) {
        let all: Vec<_> = std::mem::take(&mut *self.forwards.lock().unwrap_or_else(|p| p.into_inner()));
        for f in all {
            f.close(reason).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_addresses() {
        assert_eq!(host_spec("localhost"), "localhost");
        assert_eq!(host_spec("::1"), "[::1]");
    }

    /// A listener counts only when its process was started with the forward's own argument: another program on the
    /// port is not the tunnel.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn only_a_listener_of_the_forwards_own_process_counts() {
        let l = std::net::TcpListener::bind((BIND, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(listener_inodes(port).len(), 1);
        // This test process holds the socket; its first argument stands in for the `-L` value.
        let own = std::env::args().next().unwrap();
        assert!(listening(port, &own).await);
        assert!(!listening(port, &format!("{BIND}:{port}:localhost:5901")).await, "a foreign listener is not the tunnel");
        drop(l);
        assert!(listener_inodes(port).is_empty());
        assert!(!listening(port, &own).await);
    }
}
