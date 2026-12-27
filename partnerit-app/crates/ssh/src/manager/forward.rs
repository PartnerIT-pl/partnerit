//! SSH tunnels for other layers of the application (added in work package 3.2, for the VNC tools: VNC is not encrypted,
//! so a remote VNC server is reached through a local forward over SSH).
//!
//! A forward is an `ssh -N -L <local end>:<remote host>:<remote port> <account>@<host>` started exactly as
//! `tmux_ssh_connect` starts `ssh` ([`SshManager::launch_ssh`]): a visible terminal of the private core, the password,
//! host-key and other questions through the application's password window (`AskpassService`), the same options and
//! settings. It is not a session: it runs no shell and no command, no tool of this crate lists or uses it, and
//! [`SshManager::list`] does not show it (the sessions panel gets [`SshManager::forwards`] instead).
//!
//! Options added for a forward, before the usual ones (for `ssh` the first value of an option wins, so these hold
//! against the user's configuration): `-N` (no remote command), `ExitOnForwardFailure=yes` (a forward that cannot be set
//! up ends `ssh`), `ForwardAgent=no`, `ForwardX11=no`, `ControlMaster=no` and `ControlPath=none` (the forward must not
//! live in, or start, a multiplexing master that outlives this process), `PermitLocalCommand=no`, `Tunnel=no`,
//! `GatewayPorts=no`, and for the Unix socket `StreamLocalBindUnlink=yes` and `StreamLocalBindMask=0177`.
//!
//! The forwards of the user's own configuration (job-rrg.3). A `RemoteForward`, `DynamicForward` or `LocalForward` there
//! would open with the tunnel, where nobody asked for it, and with `ExitOnForwardFailure` a port of it that is taken (by
//! the user's own session to that host) would end the tunnel. `ClearAllForwardings=yes` drops them, but also a `-L` of the command line. So on
//! Unix `ssh` starts without one, as the master of a control socket in the private directory, and the one forward is
//! added over that socket (`ssh -F none -O forward`) once the login is done. The login itself is the one of before: the same `ssh` with the
//! same configuration. A configuration made from `ssh -G` was not chosen, because it could break one: a jump host is reached by a
//! second `ssh` that reads the same file, and it would get the settings of the target. The control socket would let any
//! program of this user open a shell without a login, so its name is removed as soon as the forward is there.
//! The way before (`-L`, with the forwards of the configuration) stays on Windows, whose `ssh` has no control sockets,
//! and where the path of the control socket would be too long.
//!
//! The local end (job-rrg.3). On Unix it is a Unix stream socket `tunnel-<pid>-<id>.sock` in the application's private
//! directory of the password window (mode 0700, owned by the user; [`AskpassService::private_dir`]), and `ssh` creates
//! it with mode 0600. Only this user can reach it, and no other user can take its name before `ssh` binds it. The TCP
//! port on 127.0.0.1 used before could be reached by every local user of the workstation, and it was picked before
//! `ssh` bound it, so another program could take it in between. On Windows the local end stays a port on 127.0.0.1:
//! Win32-OpenSSH does not forward to Unix sockets (its `-L` takes only a TCP listener), and this crate does not build
//! there yet.
//!
//! Readiness: `ssh` opens the local listener only after the login, and `-N` prints no prompt, so the forward is ready
//! when its local end listens. For the Unix socket that is the socket file appearing in the private directory (on
//! Linux, also listed as listening in `/proc/net/unix`). Nothing connects to it: a probe connection would reach the
//! remote service through the tunnel. For the TCP port (Windows) the system's list of sockets is read instead of connecting: a
//! program of this account must listen there, and no other account's. Another program of this account that took the port
//! first is not told apart (it could read the login itself); `ssh` then ends with a message, and with it the forward.
//!
//! [`AskpassService::private_dir`]: crate::askpass::AskpassService::private_dir
//!
//! It ends with [`Forward::close`], at [`SshManager::end_all`], and on its own when `ssh` exits (the server or the
//! network ended the connection, or the forward failed): the terminal is removed and `ssh_forward_closed` is written
//! with the reason, once.

use partnerit_tool_common::attempt::Attempt;
use super::{code, ssh_error_reason, Fail, SshManager, Target};
use crate::askpass::AskpassLaunch;
use crate::audit::{record, SessionCtx};
use partnerit_identity::ConversationId;
use partnerit_term_proto::{ModelStatus, TermSession};
use regex::Regex;
use serde_json::json;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// The `-L` bind address of a TCP local end: loopback only.
const BIND: &str = "127.0.0.1";

/// The longest socket path accepted. `sun_path` holds 104 bytes on macOS and the BSDs and 108 on Linux, with the
/// terminating zero, and `ssh` refuses a longer path ("path too long"); a few bytes are kept in reserve.
#[cfg_attr(not(unix), allow(dead_code))] // Windows: no Unix socket path to check (job-8vg.26)
const MAX_SOCKET_PATH: usize = 100;

/// What `ssh` appends to the path of a control socket while it makes it: a dot and 16 characters.
#[cfg(unix)]
const CONTROL_SUFFIX: usize = 17;

/// How long the master may take to answer the request for the forward.
#[cfg(unix)]
const ADD_LIMIT: Duration = Duration::from_secs(20);

/// Where the tunnel's local end is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalEnd {
    /// A Unix stream socket in the application's private directory (Unix).
    Unix(PathBuf),
    /// A TCP port on 127.0.0.1 (Windows, where `ssh` does not forward to Unix sockets).
    Tcp(u16),
}

impl fmt::Display for LocalEnd {
    /// The socket's path, or `127.0.0.1:<port>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocalEnd::Unix(p) => write!(f, "{}", p.display()),
            LocalEnd::Tcp(port) => write!(f, "{BIND}:{port}"),
        }
    }
}

/// One tunnel. Clones share it.
#[derive(Clone)]
pub struct Forward(pub(crate) Arc<ForwardInner>);

pub(crate) struct ForwardInner {
    ctx: Arc<SessionCtx>,
    target: Target,
    remote_host: String,
    remote_port: u16,
    local: LocalEnd,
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
    /// The local end on this machine: the socket's path, or `127.0.0.1:<port>` (Windows).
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

/// Whether the Unix socket `path` is there, is a socket of this user, and (on Linux) listens. Nothing connects to it
/// (see the module documentation).
#[cfg(unix)]
fn socket_listening(path: &std::path::Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let own = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() });
    #[cfg(target_os = "linux")]
    {
        own && unix_listener_listed(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        own
    }
}

/// Whether `/proc/net/unix` lists a listening socket bound to `path`: `Num RefCount Protocol Flags Type St Inode Path`,
/// with the flag `00010000` (`__SO_ACCEPTCON`, set by `listen`). Between `bind` and `listen` the file exists, but a
/// connection would be refused.
#[cfg(target_os = "linux")]
fn unix_listener_listed(path: &std::path::Path) -> bool {
    let want = path.to_string_lossy();
    std::fs::read_to_string("/proc/net/unix").unwrap_or_default().lines().skip(1).any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() == 8 && f[3] == "00010000" && f[7] == want
    })
}

/// Whether the local end listens.
async fn listening(local: &LocalEnd) -> bool {
    match local {
        #[cfg(unix)]
        LocalEnd::Unix(p) => {
            let p = p.clone();
            tokio::task::spawn_blocking(move || socket_listening(&p)).await.unwrap_or(false)
        }
        #[cfg(not(unix))]
        LocalEnd::Unix(_) => false,
        LocalEnd::Tcp(port) => {
            let port = *port;
            tokio::task::spawn_blocking(move || partnerit_local_owner::listens(port)).await.unwrap_or(false)
        }
    }
}

/// Removes the socket file of a Unix local end (`ssh` leaves it behind when it is ended).
fn remove_socket(local: &LocalEnd) {
    if let LocalEnd::Unix(p) = local {
        let _ = std::fs::remove_file(p);
    }
}

/// A free TCP port on 127.0.0.1 for the local end (Windows): the system picks one, it is released, and `ssh` binds it
/// (with `ExitOnForwardFailure` a port taken in between ends `ssh` with a clear message instead of a forward on another
/// port). Kept for Windows, where `ssh` cannot forward to a Unix socket; not used on Unix since job-rrg.3.
#[cfg_attr(unix, allow(dead_code))]
fn tcp_local_end() -> Result<LocalEnd, Fail> {
    std::net::TcpListener::bind((BIND, 0))
        .and_then(|l| l.local_addr())
        .map(|a| LocalEnd::Tcp(a.port()))
        .map_err(|e| Fail::new(code::USAGE, "no_local_port", format!("no free local port for the tunnel: {e}")))
}

/// The Unix socket of tunnel `id` in the application's private directory. A stale file of the same name is removed
/// (`ssh` would unlink it too, `StreamLocalBindUnlink=yes`).
#[cfg(unix)]
fn unix_local_end(askpass: &crate::askpass::AskpassService, id: u64) -> Result<LocalEnd, Fail> {
    let fail = |m: String| Fail::new(code::USAGE, "no_local_socket", m);
    let dir = askpass.private_dir().map_err(|e| fail(format!("no private directory for the tunnel's socket: {e}")))?;
    let path = dir.join(format!("tunnel-{}-{id}.sock", std::process::id()));
    let text = path.to_str().unwrap_or("");
    // `ssh -L` splits its argument at ':', and a space would end up inside the option; the path must be plain.
    if text.is_empty() || text.contains(':') || text.chars().any(char::is_whitespace) {
        return Err(fail(format!("the tunnel's socket path {} cannot be given to ssh (it must be UTF-8 without ':' or spaces)", path.display())));
    }
    if text.len() > MAX_SOCKET_PATH {
        return Err(fail(format!(
            "the tunnel's socket path {} is {} bytes long; a Unix socket path may have at most {MAX_SOCKET_PATH} here (the application's runtime directory is too deep)",
            path.display(),
            text.len()
        )));
    }
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(format!("a stale tunnel socket {} cannot be removed: {e}", path.display()))),
    }
    Ok(LocalEnd::Unix(path))
}

/// The path of the control socket beside the tunnel's socket, `None` where `ssh` could not make it (its name would be too
/// long) and on Windows.
fn control_path(local: &LocalEnd) -> Option<PathBuf> {
    #[cfg(unix)]
    if let LocalEnd::Unix(p) = local {
        let path = p.with_extension("ctl");
        // `ssh` replaces %-sequences in `ControlPath`.
        let text = path.to_str().filter(|t| t.len() + CONTROL_SUFFIX <= MAX_SOCKET_PATH && !t.contains('%'))?;
        // A stale file would make `ssh` go on without a control socket.
        return match std::fs::remove_file(text) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => None,
            _ => Some(path),
        };
    }
    let _ = local;
    None
}

/// Asks the `ssh` that listens on `control` for the forward `spec` (`<local end>:<host>:<port>`). The error is what
/// `ssh` said.
#[cfg(unix)]
async fn add_forward(program: PathBuf, env: std::collections::BTreeMap<String, String>, control: PathBuf, spec: String, destination: String) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new(program);
    // `-F none`: this client would ask for the forwards of the configuration too.
    cmd.args(["-F", "none", "-S"]).arg(&control).args(["-O", "forward", "-L", &spec, "--", &destination]);
    cmd.envs(env).stdin(std::process::Stdio::null()).kill_on_drop(true);
    match tokio::time::timeout(ADD_LIMIT, cmd.output()).await {
        Ok(Ok(o)) if o.status.success() => Ok(()),
        Ok(Ok(o)) => Err(String::from_utf8_lossy(&o.stderr).trim().chars().take(300).collect()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("ssh did not answer within {} s", ADD_LIMIT.as_secs())),
    }
}

#[cfg(not(unix))]
async fn add_forward(_: PathBuf, _: std::collections::BTreeMap<String, String>, _: PathBuf, _: String, _: String) -> Result<(), String> {
    Err("not available on this system".into())
}

/// Removes the file of a control socket when it is dropped, so every way out of [`SshManager::open_forward`] does.
struct Control(PathBuf);

impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Forward {
    pub fn name(&self) -> String {
        self.0.ctx.name()
    }

    /// The local end: a Unix socket in the application's private directory (Unix), or a port on 127.0.0.1 (Windows).
    pub fn local_end(&self) -> &LocalEnd {
        &self.0.local
    }

    /// The local end as text: the socket's path, or `127.0.0.1:<port>`.
    pub fn local_address(&self) -> String {
        self.0.local.to_string()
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
        remove_socket(&self.local);
        record(
            &self.audit,
            &self.ctx,
            "ssh_forward_closed",
            json!({"target": self.target.destination(), "port": self.target.port, "local": self.local.to_string(), "remote": format!("{}:{}", host_spec(&self.remote_host), self.remote_port), "reason": reason}),
        );
    }
}

impl SshManager {
    /// Opens a local forward from a Unix socket in the application's private directory (a free port on 127.0.0.1 on
    /// Windows) to `remote_host:remote_port` as seen from `target`, through
    /// `ssh` started like `tmux_ssh_connect` (see the module documentation). Waits until the forward listens (the human
    /// may be answering the password window meanwhile, up to the settings' `connect_wait`), or fails with the reason
    /// `ssh` gave. `name` names it in the password window, the terminal's labels and the audit records; `who` is the
    /// conversation that asked. The person's cancel of `attempt` ends `ssh` and takes its question off their screen; the
    /// default attempt is never cancelled.
    pub async fn open_forward(&self, who: &ConversationId, target: Target, remote_host: &str, remote_port: u16, name: &str, attempt: &Attempt) -> Result<Forward, Fail> {
        self.open_forward_as(Some(who), target, remote_host, remote_port, name, attempt).await
    }

    /// [`SshManager::open_forward`] in the person's name (the tunnel of the person's own VNC session, job-w646.5): its
    /// records name no conversation, and its password window names none. The person's cancel of `attempt` ends `ssh`.
    pub async fn open_forward_for_person(&self, target: Target, remote_host: &str, remote_port: u16, name: &str, attempt: &Attempt) -> Result<Forward, Fail> {
        self.open_forward_as(None, target, remote_host, remote_port, name, attempt).await
    }

    async fn open_forward_as(&self, who: Option<&ConversationId>, target: Target, remote_host: &str, remote_port: u16, name: &str, attempt: &Attempt) -> Result<Forward, Fail> {
        let host_ok = Regex::new(r"^([A-Za-z0-9][A-Za-z0-9.-]*|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)$").unwrap().is_match(remote_host);
        if !host_ok || remote_host.len() > 253 {
            return Err(Fail::usage(format!(
                "The remote host '{}' of the tunnel is not accepted: it must be a DNS name (at most 253 characters) or an IP address, as seen from the SSH host, so that it cannot be taken for an option. Nothing was opened. Ask the user for the host to reach through the tunnel.",
                super::shown(remote_host)
            )));
        }
        if remote_port == 0 {
            return Err(Fail::usage(partnerit_tool_common::limits::out_of_range("port", 0, 1, 65535, "", "port 0 is not a port to connect to", "Give the port of the service on the remote host. Nothing was opened.")));
        }
        self.ensure_ssh_client().await?;
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(unix)]
        let local = unix_local_end(&self.askpass, id)?;
        #[cfg(not(unix))]
        let local = tcp_local_end()?;
        let ctx = Arc::new(SessionCtx::new(id, name, self.settings.user_id.clone(), &target.host, target.port));
        if let Some(who) = who {
            ctx.set_actor(who);
        }
        let remote = format!("{}:{remote_port}", host_spec(remote_host));
        let launch = self.askpass.register(name, &format!("ssh {} port {}, tunnel to {remote}", target.destination(), target.port));
        if let Some(who) = who {
            launch.set_conversation(who.as_str());
        }
        let mut pre: Vec<String> = vec!["-N".into()];
        // `StreamLocalBindUnlink` replaces a stale socket file; `StreamLocalBindMask=0177` (OpenSSH's default, given here
        // so that a configuration file cannot widen it) makes the socket 0600. Both only concern a Unix local end.
        for o in [
            "ExitOnForwardFailure=yes",
            "ForwardAgent=no",
            "ForwardX11=no",
            "PermitLocalCommand=no",
            "Tunnel=no",
            "GatewayPorts=no",
            "StreamLocalBindUnlink=yes",
            "StreamLocalBindMask=0177",
        ] {
            pre.push("-o".into());
            pre.push(o.into());
        }
        let spec = format!("{local}:{remote}");
        let mut control = control_path(&local).map(Control);
        match &control {
            Some(c) => {
                // `ControlPersist=no`: with the user's own `yes`, `ssh` would go to the background after the login.
                for o in ["ClearAllForwardings=yes".to_string(), "ControlMaster=yes".into(), "ControlPersist=no".into(), format!("ControlPath={}", c.0.display())] {
                    pre.push("-o".into());
                    pre.push(o);
                }
            }
            None => pre.extend(["-o", "ControlMaster=no", "-o", "ControlPath=none", "-L", &spec].map(String::from)),
        }
        let (term, address, launch) = self
            .launch_ssh(&ctx, &target, name, id, "ssh-forward", &pre, launch, "ssh_forward_start", "ssh_forward_failed")
            .await
            .inspect_err(|_| remove_socket(&local))?;

        enum Out {
            Ready,
            Closed,
            Cancelled,
            Timeout,
            /// The master refused the forward, with its words.
            Refused(String),
        }
        let mut cancelled = launch.watch_cancelled();
        let wait = self.settings.connect_wait;
        let start = Instant::now();
        let out = loop {
            if closed(&term) {
                break Out::Closed;
            }
            // The control socket appears after the login, in one step (`ssh` links it into place once it listens).
            if control.as_ref().is_some_and(|c| c.0.exists()) {
                let c = control.take().expect("just seen");
                if let Err(why) = add_forward(self.settings.program.clone(), self.settings.env.clone(), c.0.clone(), spec.clone(), target.destination()).await {
                    break Out::Refused(why);
                }
            }
            if listening(&local).await {
                break Out::Ready;
            }
            if start.elapsed() >= wait {
                break Out::Timeout;
            }
            tokio::select! {
                _ = term.wait_screen(Duration::from_millis(200), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())) => {}
                _ = cancelled.wait_for(|c| *c) => break Out::Cancelled,
                _ = attempt.cancelled() => break Out::Cancelled,
            }
        };
        if !matches!(out, Out::Ready) {
            let _ = self.client.kill(&address).await;
            term.wait_screen(Duration::from_secs(5), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())).await;
            let lines = tail(&term, 6);
            let shown = shown_tail(&term, &ctx, &self.incidents, "last_lines", 6);
            drop(launch);
            let _ = self.client.rm(&address).await;
            remove_socket(&local);
            let reason = match out {
                Out::Cancelled => "cancelled_by_user",
                Out::Timeout => "timed_out",
                Out::Refused(_) => "forward_failed",
                _ => ssh_error_reason(&lines),
            };
            let reason = if reason == "ssh_ended" && lines.iter().any(|l| l.contains("forwarding failed") || l.contains("cannot listen")) { "forward_failed" } else { reason };
            record(&self.audit, &ctx, "ssh_forward_failed", json!({"target": target.destination(), "port": target.port, "remote": remote, "reason": reason, "last_line": shown.last()}));
            let why = match reason {
                "cancelled_by_user" => "the user cancelled it; ssh was ended".to_string(),
                "timed_out" => format!("the tunnel was not ready within {} s (the user may not have answered the password window); ssh was ended", wait.as_secs()),
                "host_key_changed" => "the server's host key CHANGED since the last connection (possible man-in-the-middle, or a reinstalled server). Tell the user; only they can decide and fix known_hosts".to_string(),
                "host_key_not_accepted" => "the host key was not accepted".to_string(),
                "authentication_failed" => "authentication failed (wrong password, code or key)".to_string(),
                "forward_failed" if matches!(&out, Out::Refused(w) if !w.is_empty()) => {
                    let Out::Refused(w) = &out else { unreachable!() };
                    format!("forward failed ({w})")
                }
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
            json!({"target": target.destination(), "port": target.port, "local": local.to_string(), "remote": remote, "host_fingerprints": fingerprints}),
        );
        let inner = Arc::new(ForwardInner {
            ctx,
            target,
            remote_host: remote_host.to_string(),
            remote_port,
            local,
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
                local: f.local.to_string(),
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

    /// A TCP local end is ready when a program of this account listens on it, and nothing connects to it to find out.
    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn a_tcp_end_is_ready_only_while_its_port_is_listened_on_and_is_not_connected_to() {
        let l = tokio::net::TcpListener::bind((BIND, 0)).await.unwrap();
        let end = LocalEnd::Tcp(l.local_addr().unwrap().port());
        assert!(listening(&end).await);
        assert!(tokio::time::timeout(Duration::from_millis(100), l.accept()).await.is_err(), "no probe reached the tunnel");
        drop(l);
        assert!(!listening(&end).await);
    }

    /// A Unix local end is ready only when its socket file is a socket that listens: no file, a plain file, or (on
    /// Linux) a socket file whose listener is gone, is not.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_unix_end_is_ready_only_while_its_socket_listens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnel-1-1.sock");
        let end = LocalEnd::Unix(path.clone());
        assert!(!listening(&end).await, "no file yet");
        std::fs::write(&path, b"").unwrap();
        assert!(!listening(&end).await, "a plain file is not a socket");
        std::fs::remove_file(&path).unwrap();
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(listening(&end).await);
        drop(l);
        // A test thread that forks at this very moment gives its child a copy of the listener's descriptor, and the
        // socket keeps listening until that child runs `exec` (which closes the copy): wait for it, within a bound.
        #[cfg(target_os = "linux")]
        {
            let mut tries = 0;
            while listening(&end).await && tries < 500 {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(!listening(&end).await, "the file stays, but nothing listens");
        }
        remove_socket(&end);
        assert!(!path.exists());
        assert_eq!(end.to_string(), path.display().to_string());
        assert_eq!(LocalEnd::Tcp(5901).to_string(), "127.0.0.1:5901");
    }
}
